package bouncer

import (
	"net/http"
	"strings"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
)

// Closed header kind, reason, and leg-state tokens for bouncerRemediationHeadersCustomName.
const (
	headerKindBan     = "ban"
	headerKindCaptcha = "captcha"
	headerKindError   = "error"
	// headerKindPass is the action of a request no check answered. Its only reason is headerReasonTrusted. Leg states only.
	headerKindPass = "pass"
	// headerKindUnknown replaces an AppSec action, or rule names, with no character the header can hold. Leg states only.
	headerKindUnknown = "unknown"

	headerReasonLAPI                 = "lapi"
	headerReasonRules                = "rules"
	headerReasonLAPIFailure          = "lapi-failure"
	headerReasonLAPIBackoff          = "lapi-backoff"
	headerReasonStreamUnhealthy      = "stream-unhealthy"
	headerReasonCacheFail            = "cache-fail"
	headerReasonAppsec               = "appsec"
	headerReasonAppsecChallengeEmpty = "appsec-challenge-empty"
	headerReasonAppsecActionEmpty    = "appsec-action-empty"
	headerReasonAppsecFailure        = "appsec-failure"
	headerReasonAppsecBackoff        = "appsec-backoff"
	headerReasonRateLimit            = "ratelimit"
	headerReasonRateLimitFailure     = "ratelimit-failure"
	headerReasonRateLimitBackoff     = "ratelimit-backoff"
	headerReasonModsec               = "modsec"
	headerReasonModsecFailure        = "modsec-failure"
	headerReasonModsecBackoff        = "modsec-backoff"
	headerReasonCaptchaDowngrade     = "captcha-downgrade"
	headerReasonChallenge            = "challenge"
	headerReasonClientDisconnected   = "client-disconnected"
	headerReasonClientBodyRead       = "client-body-read"
	headerReasonBodyReadTimeout      = "body-read-timeout"
	headerReasonServerReadTimeout    = "server-read-timeout"
	headerReasonCaptchaSolved        = "solved"
	// Reasons of the plugin's own answers that carry the header only with leg states on.
	headerReasonBodyTooLarge        = "body-too-large"
	headerReasonChallengeUnanswered = "challenge-unanswered"
	headerReasonClientAddress       = "client-address"
	// headerReasonTrusted is the reason of a=pass for a client in bouncerClientTrustedIps.
	headerReasonTrusted = "trusted"
	// headerReasonUnfinished stays only when no exit of ServeHTTP set the verdict.
	headerReasonUnfinished = "unfinished"

	headerKeyAction = "a"
	headerKeyReason = "r"
	headerKeyOrigin = "o"
	headerKeyBucket = "b"
	headerKeyRules  = "rules" // names of the action rules that matched. Leg states only.

	// State of one leg for a request (bouncerRemediationHeadersLegStates). The member key is legBinding.leg.
	legStateOK      = "ok"      // gave a verdict: allow
	legStateBlocked = "blocked" // gave a verdict: block or challenge, whatever the router then did
	legStateFailure = "failure" // was needed and gave no verdict, whatever the failure action
	legStateBackoff = "backoff" // skipped by its backoff gate
	legStateBypass  = "bypass"  // skipped on purpose: action rule, or the captcha page's own request

	// Reason of a LAPI leg in legStateFailure (lapi-reason): a passed request has no r that tells it.
	legReasonNoConnection    = "no-connection"             // no LAPI client is published
	legReasonQueryFail       = "query-fail"                // a live or none lookup got no answer
	legReasonCacheFail       = headerReasonCacheFail       // the Redis cache read failed
	legReasonStreamUnhealthy = headerReasonStreamUnhealthy // no decision, and the stream is unhealthy
	legReasonStreamNotLoaded = "stream-not-loaded"         // no decision, and no stream load has finished
)

// headerValueCaptchaSolved is the formatted value of the redirect after a solve. A constant, so the captcha
// gate does not build it on every challenge page.
const headerValueCaptchaSolved = headerKeyAction + "=" + headerKindCaptcha + "," + headerKeyReason + "=" + headerReasonCaptchaSolved

// headerValueUnfinished is the verdict header of a request until its answer is known. Leg states only.
const headerValueUnfinished = headerKeyAction + "=" + headerKindError + "," + headerKeyReason + "=" + headerReasonUnfinished

// formatRemediationHeader builds the value as a Structured Fields Dictionary (RFC 9651) with short keys
// and no spaces: a=kind,r=reason, then o=<origin> for lapi or b=<bucket> for ratelimit when that field is
// non-empty (headerThirdField). Empty kind or reason returns empty; it does not invent allow: pass.
func formatRemediationHeader(kind, reason, origin string) string {
	kindItem, reasonItem := sfBareItem(kind), sfBareItem(reason)
	if kindItem == "" || reasonItem == "" {
		return ""
	}
	value := headerKeyAction + "=" + kindItem + "," + headerKeyReason + "=" + reasonItem
	if key, third := headerThirdField(reason, origin); third != "" {
		value += "," + key + "=" + third
	}
	return value
}

// headerThirdField is the key and encoded value of the extra member a reason carries: o=<metrics origin>
// for lapi, b=<bucket name> (the origin after plugin:ratelimit:) for ratelimit, and none for the ratelimit
// origin without a bucket (plugin:ratelimit). Every other reason has none.
func headerThirdField(reason, origin string) (key, value string) {
	switch reason {
	case headerReasonLAPI:
		return headerKeyOrigin, sfBareItem(origin)
	case headerReasonRateLimit:
		if !strings.HasPrefix(origin, lapi.OriginPluginRateLimitPrefix) {
			return "", ""
		}
		return headerKeyBucket, sfBareItem(origin[len(lapi.OriginPluginRateLimitPrefix):])
	default:
		return "", ""
	}
}

// legStates collects the action rules that matched one request and the state of each leg
// (bouncerRemediationHeadersLegStates).
// It is nil with leg states off; every method accepts nil.
type legStates struct {
	// parts are the pieces of the ",rules=<names>" and ",<leg>=<state>" members, joined once: under Yaegi each + costs an allocation.
	parts []string
}

// legStatesParts is the room for the rules (two pieces), four legs of four pieces each, and one reason (four pieces).
const legStatesParts = 22

// newLegStates starts the leg states of one request, or returns nil with leg states off. The header says
// a=error,r=unfinished until the writer of the response replaces it, so a panic or an exit that sets no
// verdict stays visible. That also replaces the value of an earlier middleware.
func (b *Bouncer) newLegStates(rw http.ResponseWriter) *legStates {
	if !b.legStatesInHeader {
		return nil
	}
	rw.Header().Set(b.remediationCustomHeader, headerValueUnfinished)
	return &legStates{parts: make([]string, 0, legStatesParts)}
}

// setRules records the action rules that matched (httprule.ActionMatch.RuleNames), before any leg sets its
// state. Names with no character the header can hold give rules=unknown, so a match always leaves a trace.
func (s *legStates) setRules(names string) {
	if s == nil || names == "" {
		return
	}
	item := sfBareItem(names)
	if item == "" {
		item = headerKindUnknown
	}
	s.parts = append(s.parts, ","+headerKeyRules+"=", item)
}

// set records the state of one leg. It ignores a leg this router does not use. A leg sets its state once
// per request, before it applies any action.
func (s *legStates) set(leg *legBinding, state string) {
	if s == nil || !leg.subscribed {
		return
	}
	s.parts = append(s.parts, ",", leg.leg, "=", state)
}

// setFailure records legStateFailure for one leg and why: <leg>=failure,<leg>-reason=<reason>.
func (s *legStates) setFailure(leg *legBinding, reason string) {
	if s == nil || !leg.subscribed {
		return
	}
	s.set(leg, legStateFailure)
	s.parts = append(s.parts, ",", leg.leg, "-reason=", reason)
}

// appendTo returns value followed by the states recorded so far.
func (s *legStates) appendTo(value string) string {
	if s == nil {
		return value
	}
	return value + strings.Join(s.parts, "")
}

// setRemediationHeader sets bouncerRemediationHeadersCustomName to the formatted value and the leg states for
// this response. It does nothing when the operator did not name the header or the value is empty.
func (b *Bouncer) setRemediationHeader(rw http.ResponseWriter, states *legStates, kind, reason, origin string) {
	if b.remediationCustomHeader == "" {
		return
	}
	if value := formatRemediationHeader(kind, reason, origin); value != "" {
		rw.Header().Set(b.remediationCustomHeader, states.appendTo(value))
	}
}

// setLegStatesPassHeader sets the verdict header of a request that goes on to next: a=pass, no reason, and the
// leg states. It does nothing with leg states off.
func (b *Bouncer) setLegStatesPassHeader(rw http.ResponseWriter, states *legStates) {
	if states == nil {
		return
	}
	rw.Header().Set(b.remediationCustomHeader, states.appendTo(headerKeyAction+"="+headerKindPass))
}

// setLegStatesHeader sets the verdict header of an outcome that carries no header with leg states off:
// kind, reason, and the leg states. It does nothing with leg states off.
func (b *Bouncer) setLegStatesHeader(rw http.ResponseWriter, states *legStates, kind, reason string) {
	if states == nil {
		return
	}
	b.setRemediationHeader(rw, states, kind, reason, "")
}

// setLegStatesErrorHeader is setLegStatesHeader for an answer of the plugin itself: a=error.
func (b *Bouncer) setLegStatesErrorHeader(rw http.ResponseWriter, states *legStates, reason string) {
	b.setLegStatesHeader(rw, states, headerKindError, reason)
}

// appsecRelayHeaderValue is the verdict header value of a relayed AppSec answer, with the leg states.
// An action with no character the header can hold gives an empty value, or a=unknown with leg states on.
func appsecRelayHeaderValue(states *legStates, action string) string {
	value := formatAppsecRelayHeader(action)
	if value == "" && states != nil {
		value = formatRemediationHeader(headerKindUnknown, headerReasonAppsec, "")
	}
	return states.appendTo(value)
}

// sfBareItem serializes value as a Structured Fields bare item: a token when it is one (letter or *
// first, then tchar, ":" or "/"), otherwise a quoted string. Surrounding spaces are trimmed, and bytes a
// string cannot hold (controls, DEL, non-ASCII) are dropped, so the value cannot split a log line.
// Empty in, or nothing left, returns empty.
func sfBareItem(value string) string {
	var b strings.Builder
	for _, c := range []byte(value) {
		if c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	value = strings.TrimSpace(b.String())
	if value == "" || isSFToken(value) {
		return value
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
}

// isSFToken reports whether value is a Structured Fields token (RFC 9651 section 3.3.4).
func isSFToken(value string) bool {
	for i, c := range []byte(value) {
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if i == 0 {
			if !isAlpha && c != '*' {
				return false
			}
			continue
		}
		if !isAlpha && !(c >= '0' && c <= '9') && !strings.ContainsRune("!#$%&'*+-.^_`|~:/", rune(c)) {
			return false
		}
	}
	return value != ""
}

// headerReasonFromOrigin maps a metrics origin to a closed header reason.
// Plugin origins stay a reason token. Every other origin is lapi (o= carries that origin).
// A *-backoff reason is never derived here: a backoff answer shares its leg's failure origin, and
// the leg that answered the gate skip passes that reason to the writer.
func headerReasonFromOrigin(origin string) string {
	if strings.HasPrefix(origin, lapi.OriginPluginRulesPrefix) {
		return headerReasonRules
	}
	if strings.HasPrefix(origin, lapi.OriginPluginRateLimitPrefix) {
		return headerReasonRateLimit
	}
	switch origin {
	case lapi.OriginPluginLapiFailure:
		return headerReasonLAPIFailure
	case lapi.OriginPluginTechStreamFail:
		return headerReasonStreamUnhealthy
	case lapi.OriginPluginTechCacheFail:
		return headerReasonCacheFail
	case lapi.OriginPluginAppsecFailure:
		return headerReasonAppsecFailure
	case lapi.OriginPluginRateLimitChallengeForm:
		return headerReasonRateLimit
	case lapi.OriginPluginRateLimitFailure:
		return headerReasonRateLimitFailure
	case lapi.OriginPluginModsecFailure:
		return headerReasonModsecFailure
	default:
		return headerReasonLAPI
	}
}

// formatAppsecRelayHeader is the structured header for a relayed AppSec envelope (challenge, or an unknown action with a body).
// An unknown action is kept as the a= member, serialized like any other bare item.
func formatAppsecRelayHeader(action string) string {
	switch action {
	case appsec.ActionChallenge:
		return formatRemediationHeader(headerKindCaptcha, headerReasonChallenge, "")
	default:
		return formatRemediationHeader(action, headerReasonAppsec, "")
	}
}
