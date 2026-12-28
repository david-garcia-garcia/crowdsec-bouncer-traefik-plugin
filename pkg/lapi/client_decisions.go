package lapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionstore"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/failurecause"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// streamStartup is whether this poll asks LAPI for the full decision set (startup=true).
func (c *Client) streamStartup() bool {
	return atomic.LoadInt64(&c.isCrowdsecStreamHealthy) == 0 || atomic.LoadInt64(&c.isCrowdsecStreamStartup) != 0
}

// streamQuery is the LAPI/CAPI stream RawQuery. LAPI adds scopes= and the decision filters when this is not CAPI.
func (c *Client) streamQuery() string {
	query := fmt.Sprintf("startup=%t", c.streamStartup())
	if c.crowdsecStreamRoute != crowdsecLapiStreamRoute {
		return query
	}
	return query + "&scopes=" + c.streamScopeQuery + c.decisionFilterQuery
}

// storeStreamDecision Puts one non-Range stream decision into the DecisionStore.
func (c *Client) storeStreamDecision(item Decision, duration int64) {
	stored, ok := c.streamPutItem(item, duration)
	if !ok {
		return
	}
	c.decisionStore.PutMany([]decisionstore.Decision{stored})
}

// ingestRemediationKind is the store letter for one LAPI decision type at ingest.
// ban and captcha keep RemediationValue; any other type follows the remediation fallback:
// ban, captcha, or empty (not stored) under ignore.
func (c *Client) ingestRemediationKind(decisionType string) string {
	kind := decisionscope.RemediationValue(decisionType)
	if kind != "" {
		return kind
	}
	fallback := c.effectiveRemediationFallback()
	if c.log != nil {
		logger.Trace(c.log, "handleStreamCache:unknownType", "type", decisionType, "fallback", fallback)
	}
	switch fallback {
	case configuration.LapiRemediationFallbackCaptcha:
		return decisionscope.CaptchaValue
	case configuration.LapiRemediationFallbackIgnore:
		return ""
	}
	return decisionscope.BannedValue
}

// effectiveRemediationFallback is the opener lapiRemediationFallback, ban when unset.
func (c *Client) effectiveRemediationFallback() string {
	return configuration.EffectiveLapiRemediationFallback(c.remediationFallback)
}

// deletedTypeClearsStore is whether a stream Deleted row of decisionType may drop the stored slot or CIDR.
// ban and captcha always may; any other type may only when the remediation fallback stores it (ban or captcha).
func (c *Client) deletedTypeClearsStore(decisionType string) bool {
	if decisionscope.RemediationValue(decisionType) != "" {
		return true
	}
	switch c.effectiveRemediationFallback() {
	case configuration.LapiRemediationFallbackBan, configuration.LapiRemediationFallbackCaptcha:
		return true
	}
	return false
}

// streamPutItem is the Ip/header stream New item to store, or false when the decision is skipped.
func (c *Client) streamPutItem(item Decision, duration int64) (decisionstore.Decision, bool) {
	origin := MetricsOrigin(item.Origin, item.Scenario)
	kind := c.ingestRemediationKind(item.Type)
	if kind == "" {
		// The remediation fallback is ignore: this type is not stored.
		return decisionstore.Decision{}, false
	}
	scope := decisionscope.NormalizeScope(item.Scope)
	if scope == decisionscope.ScopeRange {
		return decisionstore.Decision{}, false
	}
	if scope != decisionscope.ScopeIP && scope != "" {
		if !c.openerCoversScope(scope) && !c.openerCoversScope(decisionscope.StreamScopeToken(scope)) {
			c.log.Debug("handleStreamCache:ignoredScope", "scope", item.Scope)
			return decisionstore.Decision{}, false
		}
	}
	if !c.storableValue(scope, item.Value) {
		return decisionstore.Decision{}, false
	}
	return decisionstore.Decision{
		Scope: scope, Value: item.Value, Kind: kind, Origin: origin, Scenario: item.Scenario, DurationSec: duration,
	}, true
}

// deleteStreamDecision Deletes one non-Range stream decision from the DecisionStore.
func (c *Client) deleteStreamDecision(item Decision) {
	stored, ok := c.streamDeleteItem(item)
	if !ok {
		return
	}
	c.decisionStore.DeleteMany([]decisionstore.Decision{stored})
}

// streamDeleteItem is the Ip/header stream Deleted item to drop, or false when the decision is skipped.
func (c *Client) streamDeleteItem(item Decision) (decisionstore.Decision, bool) {
	scope := decisionscope.NormalizeScope(item.Scope)
	if scope == decisionscope.ScopeRange {
		return decisionstore.Decision{}, false
	}
	if !c.deletedTypeClearsStore(item.Type) {
		return decisionstore.Decision{}, false
	}
	if !c.storableValue(scope, item.Value) {
		return decisionstore.Decision{}, false
	}
	return decisionstore.Decision{Scope: scope, Value: item.Value}, true
}

// storableValue is whether an Ip or header-scope stream value has a slot key. An Ip value that is
// not an address (nor a /32 or /128) has none and is skipped at TRACE, like an unknown type.
func (c *Client) storableValue(scope, value string) bool {
	if decisionstore.SlotKey(scope, value) != "" {
		return true
	}
	c.traceInvalidValue(scope, value)
	return false
}

// traceInvalidValue logs one stream value skipped because it cannot be stored.
func (c *Client) traceInvalidValue(scope, value string) {
	if c.log != nil {
		logger.Trace(c.log, "handleStreamCache:invalidValue", "scope", scope, "value", value)
	}
}

// queryLiveDecisions GETs LAPI decisions for rawQuery plus the decision filters and returns the strongest kind and origin.
// The live/none gate admits the GET first: a denial returns ErrGateSkip and sends nothing, and an
// admitted GET records its health on the gate before the body is parsed.
func (c *Client) queryLiveDecisions(rawQuery string) (liveResult, error) {
	// Admission never waits on the inbound request: the live GET does not carry its context either.
	ticket, admitErr := c.gate.Admit(context.Background())
	if admitErr != nil {
		c.log.Error("fail to admit LAPI live query", "error", admitErr)
		return liveResult{}, fmt.Errorf("handleNoStreamCache:admission %w", admitErr)
	}
	if !ticket.Admitted {
		return liveResult{}, ErrGateSkip
	}

	// One live GET, recorded as LAPI health whatever the body holds.
	routeURL := url.URL{
		Scheme:   c.crowdsecScheme,
		Host:     c.crowdsecHost,
		Path:     c.crowdsecPath + crowdsecLapiRoute,
		RawQuery: rawQuery + c.decisionFilterQuery,
	}
	body, err := c.liveQuery(routeURL.String())
	c.gate.Record(ticket, liveQueryHealthy(err))
	if err != nil {
		return liveResult{}, err
	}

	// Parse: a parse error is still a failed lookup, but LAPI answered, so the gate saw a success.
	if bytes.Equal(body, []byte("null")) {
		return liveResult{kind: decisionscope.NoBannedValue}, nil
	}
	var items []Decision
	err = json.Unmarshal(body, &items)
	if err != nil {
		return liveResult{}, fmt.Errorf("handleNoStreamCache:parseBody %w: %w", errBadResponse, err)
	}
	if len(items) == 0 {
		return liveResult{kind: decisionscope.NoBannedValue}, nil
	}
	picked := c.strongestLiveDecision(items)
	if picked == nil {
		return liveResult{kind: decisionscope.NoBannedValue}, nil
	}
	parsedDuration, err := time.ParseDuration(picked.Duration)
	if err != nil {
		return liveResult{}, fmt.Errorf("handleNoStreamCache:parseDuration %w: %w", errBadResponse, err)
	}
	origin := MetricsOrigin(picked.Origin, picked.Scenario)
	return liveResult{
		kind:     c.ingestRemediationKind(picked.Type),
		origin:   origin,
		scenario: picked.Scenario,
		duration: parsedDuration,
	}, nil
}

// liveQueryHealthy reports whether a live GET outcome shows LAPI answering: no error, or a 4xx
// other than 429 (a wrong key is a configuration error, not an outage, and the failure action
// still applies to it). A transport error, a missing transport, a body read error, 429, and any
// 5xx are failures that spend the gate budget.
func liveQueryHealthy(err error) bool {
	if err == nil {
		return true
	}
	// sendQuery returns statusError unwrapped. errors.As panics on an interpreted type under Yaegi v0.16.
	status, ok := err.(*statusError) //nolint:errorlint // see above
	if !ok {
		return false
	}
	return status.code >= http.StatusBadRequest && status.code < http.StatusInternalServerError && status.code != http.StatusTooManyRequests
}

// errBadResponse marks a LAPI answer that could not be read.
var errBadResponse = errors.New("bad response")

// FailureCause is the failurecause name of an error LiveLookup returned with no active remediation.
func FailureCause(err error) string {
	// A direct assertion, as in liveQueryHealthy.
	if status, ok := err.(*statusError); ok { //nolint:errorlint // see liveQueryHealthy
		return failurecause.Status(status.code)
	}
	if errors.Is(err, errBadResponse) {
		return failurecause.BadResponse
	}
	return failurecause.Unreachable
}

// liveResult is one live/none LAPI query: kind, metrics origin, raw scenario, and decision TTL.
type liveResult struct {
	kind     string
	origin   string
	scenario string
	duration time.Duration
}

// preferLiveResult keeps ban over captcha over empty and the winner's origin, scenario, and duration.
func preferLiveResult(current, incoming liveResult) liveResult {
	if decisionscope.PreferRemediation(current.kind, incoming.kind) != current.kind {
		return incoming
	}
	if current.kind == "" {
		return incoming
	}
	return current
}

// OriginName is a thin store forward. Unknown id is empty.
func (c *Client) OriginName(id uint16) string {
	if c == nil || c.decisionStore == nil {
		return ""
	}
	return c.decisionStore.OriginName(id)
}

// strongestLiveDecision returns the first ban by ingest kind, else the first captcha.
// Unknown types rank as the remediation fallback stores them; under ignore they are never picked.
func (c *Client) strongestLiveDecision(items []Decision) *Decision {
	var fallback *Decision
	for i := range items {
		kind := c.ingestRemediationKind(items[i].Type)
		if kind == decisionscope.BannedValue {
			return &items[i]
		}
		if kind == decisionscope.CaptchaValue && fallback == nil {
			fallback = &items[i]
		}
	}
	return fallback
}

// mergeLiveScope queries one header-mapped scope and keeps ban over the current live remediation.
// A query failure is returned alongside the caller's unchanged verdict so the caller can fail
// closed instead of reading it as "this scope has no decision". It is logged at WARN because an
// operator must see a scope path that stopped answering.
func (c *Client) mergeLiveScope(chosen liveResult, scope, identifier string, isLiveMode bool, defaultDecisionSeconds int64) (liveResult, error) {
	if identifier == "" {
		return chosen, nil
	}
	headerChosen, headerErr := c.queryLiveDecisions("scope=" + url.QueryEscape(scope) + "&value=" + url.QueryEscape(identifier))
	if headerErr != nil {
		// A gate skip already logged its one backoff WARN; a line per skipped request would defeat it.
		if !errors.Is(headerErr, ErrGateSkip) {
			c.log.Warn("handleNoStreamCache:scopeQuery", "scope", scope, "error", headerErr)
		}
		return chosen, headerErr
	}
	c.cacheLiveScope(scope, identifier, headerChosen, isLiveMode, defaultDecisionSeconds)
	return preferLiveResult(chosen, headerChosen), nil
}

// cacheLiveScope stores a live/none header-scope result when live caching is on.
func (c *Client) cacheLiveScope(scope, identifier string, result liveResult, isLiveMode bool, defaultDecisionSeconds int64) {
	if !isLiveMode || defaultDecisionSeconds <= 0 {
		return
	}
	if !decisionscope.IsActiveRemediation(result.kind) {
		c.memoLive(scope, identifier, decisionscope.NoBannedValue, "", "", defaultDecisionSeconds)
		return
	}
	c.memoLive(scope, identifier, result.kind, result.origin, result.scenario, liveCacheTTL(result.duration, defaultDecisionSeconds))
}

// memoLive writes a live/none TTL slot through the decision store.
func (c *Client) memoLive(scope, value, kind, origin, scenario string, durationSec int64) {
	if c == nil || c.decisionStore == nil {
		return
	}
	c.decisionStore.Put(decisionstore.Decision{
		Scope: scope, Value: value, Kind: kind, Origin: origin, Scenario: scenario, DurationSec: durationSec,
	})
}

// liveCacheTTL is the live-mode cache TTL: min(decision duration, defaultDecisionSeconds).
func liveCacheTTL(duration time.Duration, defaultDecisionSeconds int64) int64 {
	durationSecond := int64(duration.Seconds())
	if durationSecond <= 0 || defaultDecisionSeconds < durationSecond {
		return defaultDecisionSeconds
	}
	return durationSecond
}
