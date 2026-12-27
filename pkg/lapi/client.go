// Package lapi is the reclaim value for one CrowdSec LAPI/CAPI decisions backend.
package lapi

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/admission"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionstore"
)

// Operator-visible lifecycle and stream-health lines (stable for log grep).
const (
	MsgConnectionStarted  = "crowdsec lapi instance started"
	MsgConnectionSleeping = "crowdsec lapi instance sleeping"
	MsgConnectionWaking   = "crowdsec lapi instance waking"
	MsgConnectionClosed   = "crowdsec lapi instance closed"
	MsgStreamUnhealthy    = "crowdsec stream became unhealthy"
	MsgStreamHealthy      = "crowdsec stream became healthy"
	// MsgStartupWaitTimedOut is the WARN line when lapiStreamStartupWaitSeconds ends without a stream sync.
	MsgStartupWaitTimedOut = "crowdsec stream startup wait timed out"
	// MsgStartupWaitOutlastsGrace is the WARN line when lapiStreamStartupWaitSeconds is not below reclaimGraceSeconds.
	MsgStartupWaitOutlastsGrace = "crowdsec stream startup wait is not shorter than reclaimGraceSeconds"
	// MsgBackoffStarted is the WARN line when the live/none admission gate starts skipping LAPI.
	MsgBackoffStarted = "crowdsec lapi backoff started"
	// MsgBackoffEnded is the INFO line when a live/none LAPI probe succeeds after a backoff.
	MsgBackoffEnded = "crowdsec lapi backoff ended"
	// MsgUnknownOrigins is the WARN line when lapiOrigins has words that are not a CrowdSec origin.
	MsgUnknownOrigins = "crowdsec lapi unknown origins in lapiOrigins"
	// MsgDecisionFiltersIgnored is the WARN line when an alone connection has decision filters.
	MsgDecisionFiltersIgnored = "crowdsec lapi decision filters ignored in alone mode"
	// MsgStreamFiltersHideDecisions is the WARN line when a stream connection has decision filters.
	MsgStreamFiltersHideDecisions = "crowdsec lapi stream decision filters can hide decisions"
)

// gateKey is the admission leg name and gate key of the live/none LAPI gate.
const gateKey = "lapi"

// ErrGateSkip is a denied live/none LAPI admission: no GET was sent and nothing was cached.
// The router answers it with bouncerLapiBackOffAction, not bouncerLapiFailureAction.
var ErrGateSkip = errors.New("lapiQuery:unhealthySkip")

// Decision is the body returned from Crowdsec LAPI.
type Decision struct {
	ID        int    `json:"id"`
	Origin    string `json:"origin"`
	Type      string `json:"type"`
	Scope     string `json:"scope"`
	Value     string `json:"value"`
	Duration  string `json:"duration"`
	Scenario  string `json:"scenario"`
	Simulated bool   `json:"simulated"`
}

// Client owns stream ticker, a reclaimed DecisionStore, LAPI/CAPI HTTP, and metrics.
type Client struct {
	mu       sync.Mutex
	closed   bool
	sleeping bool // last reclaim holder gone; tickers stopped until Wake or Close

	crowdsecScheme       string
	crowdsecHost         string
	crowdsecPath         string
	crowdsecMode         string
	crowdsecMachineID    string
	crowdsecPassword     string
	crowdsecScenarios    []string
	updateInterval       int64
	metricsInterval      int64
	updateMaxFailure     int64
	crowdsecStreamRoute  string
	decisionScopeHeaders map[string]string // write-once first-create residue; not the live union
	sessionKey           string            // ownership Open key
	streamScopeQuery     string            // encoded scopes= value: ip,range plus opener lapiStreamScopes
	decisionFilterQuery  string            // encoded opener filter parameters, each with a leading &; empty without filters
	streamScopeSet       map[string]struct{}
	middlewareName       string
	instanceName         string
	incarnation          string
	lapiKey              string
	remediationFallback  string // opener lapiRemediationFallback; store letter for a type that is neither ban nor captcha

	transport     atomic.Value // *transport; not atomic.Pointer[T] (Yaegi v0.16)
	decisionStore *decisionstore.Store
	log           *slog.Logger
	pluginVersion string

	// int64 0/1 published with atomic.LoadInt64/StoreInt64 (Yaegi v0.16: not atomic.Bool / atomic.Int64 / atomic.Pointer[T]).
	isCrowdsecStreamStartup int64
	isCrowdsecStreamHealthy int64
	updateFailure           int64
	streamTimer             *pollTimer
	startup                 *startupWait // set before the first poll, then read-only; nil without a wait
	metricsTimer            *pollTimer
	metricsReporter         *MetricsReporter
	streamFetches           int64
	gate                    *admission.Gate // live/none admission gate; nil in stream/alone or when the period is 0
}

// Prepare resolves secrets and CAPI/LAPI routing on cfg. Call before Key and New: the request URLs
// append their route to LapiPath and the identities hash it, so its trailing slash is settled here once.
func Prepare(cfg *configuration.Config, _ *slog.Logger, traefikName string) error {
	if cfg.LapiEnabled && strings.TrimSpace(cfg.LapiInstanceName) == "" {
		cfg.LapiInstanceName = traefikName
	}
	if cfg.LapiMode == configuration.AloneMode {
		cfg.LapiCapiMachineID, _ = configuration.GetVariable(cfg, "LapiCapiMachineID")
		cfg.LapiCapiPassword, _ = configuration.GetVariable(cfg, "LapiCapiPassword")
		cfg.LapiScheme = configuration.HTTPS
		cfg.LapiHost = crowdsecCapiHost
		cfg.LapiPath = "/"
		cfg.LapiUpdateIntervalSeconds = 7200
	} else {
		apiKey, errKey := configuration.GetVariable(cfg, "LapiKey")
		if errKey == nil {
			cfg.LapiKey = apiKey
		}
		// One spelling per LAPI address: "/lapi" is "/lapi/", and empty is "/".
		if !strings.HasSuffix(cfg.LapiPath, "/") {
			cfg.LapiPath += "/"
		}
	}
	if cfg.LapiRedisEnabled {
		cfg.LapiRedisPassword, _ = configuration.GetVariable(cfg, "LapiRedisPassword")
	}
	return nil
}

// New constructs a Client and starts tickers. store is the reclaimed DecisionStore for this cursor.
// Call Prepare first. middlewareName and bindKey are stored before tickers start so stream logs
// do not race the Open callback. Close stops tickers and HTTP only; it does not Close the shared store.
func New(config *configuration.Config, log *slog.Logger, pluginVersion string, store *decisionstore.Store, middlewareName, bindKey string) (*Client, error) {
	log = log.With(
		"traefikName", middlewareName,
		"instanceName", config.LapiInstanceName,
		"leg", "lapi",
		"sessionKey", bindKey,
	)
	crowdsecStreamRoute := crowdsecLapiStreamRoute
	if config.LapiMode == configuration.AloneMode {
		crowdsecStreamRoute = crowdsecCapiStreamRoute
	}
	next, err := newTransport(config, log)
	if err != nil {
		log.Error("New:getTLSConfigCrowdsec fail to get tlsConfig", "error", err)
		return nil, err
	}
	if config.LapiMode != configuration.AloneMode && config.LapiKey == "" && next.clientCertCount() == 0 {
		log.Error("New:lapiKey fail to get LapiKey and no client certificate setup")
		return nil, errors.New("LapiKey is missing")
	}
	if store == nil {
		return nil, errors.New("decision store is required")
	}

	startup := int64(1)
	if store.StreamReady() != 0 {
		startup = 0
	}

	gate, err := newLiveGate(config, log)
	if err != nil {
		return nil, err
	}

	warnDecisionFilters(config, log)

	streamScopes := decisionscope.CanonicalStreamScopes(config.LapiStreamScopes)
	scopeSet := make(map[string]struct{}, 8)
	for _, name := range streamScopes {
		scopeSet[name] = struct{}{}
		scopeSet[strings.ToLower(name)] = struct{}{}
	}

	client := &Client{
		crowdsecMode:            config.LapiMode,
		crowdsecScheme:          config.LapiScheme,
		crowdsecHost:            config.LapiHost,
		crowdsecPath:            config.LapiPath,
		crowdsecMachineID:       config.LapiCapiMachineID,
		crowdsecPassword:        config.LapiCapiPassword,
		crowdsecScenarios:       config.LapiCapiScenarios,
		updateInterval:          config.LapiUpdateIntervalSeconds,
		metricsInterval:         config.LapiMetricsUpdateIntervalSeconds,
		updateMaxFailure:        config.LapiUpdateMaxFailure,
		decisionScopeHeaders:    decisionscope.NormalizeDecisionScopeHeaders(config.BouncerDecisionScopeHeaders),
		crowdsecStreamRoute:     crowdsecStreamRoute,
		streamScopeQuery:        encodeQueryWords(streamScopes),
		decisionFilterQuery:     encodeDecisionFilters(sentDecisionFilters(config)),
		streamScopeSet:          scopeSet,
		sessionKey:              bindKey,
		middlewareName:          middlewareName,
		instanceName:            config.LapiInstanceName,
		lapiKey:                 config.LapiKey,
		remediationFallback:     configuration.EffectiveLapiRemediationFallback(config.LapiRemediationFallback),
		log:                     log,
		pluginVersion:           pluginVersion,
		isCrowdsecStreamStartup: startup,
		isCrowdsecStreamHealthy: 1,
		decisionStore:           store,
		gate:                    gate,
	}
	client.incarnation = fmt.Sprintf("%p", client)
	client.metricsReporter = newMetricsReporter(client, time.Now())
	client.transport.Store(next)

	client.startStream(config, log)

	if config.LapiMetricsUpdateIntervalSeconds > 0 {
		client.metricsReporter.lastMetricsPush = time.Now()
		// With a startup wait in alone, only the first poll logs in: a push now would have no token.
		if config.LapiMode != configuration.AloneMode || client.startup == nil {
			go client.handleMetricsTicker()
		}
		client.metricsTimer = startPollTimer("metrics", client.metricsInterval, log, func() {
			client.handleMetricsTicker()
		})
	}

	client.log.Info(MsgConnectionStarted, "incarnation", client.incarnation, "mode", client.crowdsecMode, "host", client.crowdsecHost, "reason", "started")
	return client, nil
}

// warnDecisionFilters logs the WARN lines about the configured decision filters: in alone, only that
// alone ignores them; in the other modes, which origins CrowdSec does not ship, and in stream that
// LAPI picks the longest decision before it applies the filters.
func warnDecisionFilters(config *configuration.Config, log *slog.Logger) {
	filters := configuration.NewLapiDecisionFilters(config)
	if config.LapiMode == configuration.AloneMode {
		if !filters.Empty() {
			log.Warn(MsgDecisionFiltersIgnored, "mode", config.LapiMode)
		}
		return
	}
	if unknown := filters.UnknownOrigins(); len(unknown) > 0 {
		log.Warn(MsgUnknownOrigins, "origins", strings.Join(unknown, ","))
	}
	if config.LapiMode == configuration.StreamMode && !filters.Empty() {
		log.Warn(MsgStreamFiltersHideDecisions, "mode", config.LapiMode,
			"detail", "LAPI keeps the longest decision per value and type before it filters: "+
				"a longer decision the filters leave out hides a shorter one they select; use live or none when that matters")
	}
}

// newLiveGate builds the live/none admission gate, or nil. stream and alone poll LAPI on a ticker
// and already have lapiUpdateMaxFailure, so liveGatePeriodSecs is 0 there and no gate is built.
func newLiveGate(config *configuration.Config, log *slog.Logger) (*admission.Gate, error) {
	return admission.New(admission.Config{
		Leg:        gateKey,
		PeriodSecs: liveGatePeriodSecs(config),
		MsgStarted: MsgBackoffStarted,
		MsgEnded:   MsgBackoffEnded,
	}, log)
}

// GateForTest is the live/none admission gate, or nil in stream/alone or when the period is 0.
func (c *Client) GateForTest() *admission.Gate {
	if c == nil {
		return nil
	}
	return c.gate
}

// Close stops tickers and idle LAPI HTTP. Safe to call more than once.
// Remaining usage-metrics are POSTed to LAPI before HTTP is torn down.
// Does not Close the shared DecisionStore; only the store's reclaim Close hook does.
// Does not cancel an in-flight stream GET; that poll may finish apply after Close starts.
func (c *Client) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.sleeping = false
	c.startup.end(nil)
	c.streamTimer.stop()
	c.metricsTimer.stop()
	c.streamTimer = nil
	c.metricsTimer = nil
	c.mu.Unlock()

	c.drainMetrics()

	c.mu.Lock()
	defer c.mu.Unlock()
	c.gate.Close()
	if current := c.currentTransport(); current != nil {
		closeIdle(current.liveClient)
	}
	c.log.Info(MsgConnectionClosed, "incarnation", c.incarnation, "mode", c.crowdsecMode, "host", c.crowdsecHost, "reason", "closed")
	dropStreamOwner(c.crowdsecHost, c.lapiKey, c.middlewareName)
}

// Sleep stops stream and metrics tickers and keeps HTTP, the DecisionStore, and the LAPI
// cursor. Reclaim calls this when the last constructor ctx is gone. Not Close.
// Does not wait for an in-flight stream GET and does not cancel it.
// Remaining usage-metrics are POSTed asynchronously so the reclaim table lock is not held on LAPI.
func (c *Client) Sleep() {
	c.mu.Lock()
	if c.closed || c.sleeping {
		c.mu.Unlock()
		return
	}
	c.sleeping = true
	c.streamTimer.stop()
	c.metricsTimer.stop()
	c.streamTimer = nil
	c.metricsTimer = nil
	c.mu.Unlock()
	c.log.Debug(MsgConnectionSleeping, "incarnation", c.incarnation, "mode", c.crowdsecMode, "host", c.crowdsecHost, "reason", "sleeping")
	go c.drainMetrics()
}

// Wake starts stream and metrics tickers again after Sleep. startup=false: the
// DecisionStore is still warm; CrowdSec still holds stream_cursor on the bouncer row.
func (c *Client) Wake() {
	c.mu.Lock()
	if c.closed || !c.sleeping {
		c.mu.Unlock()
		return
	}
	c.sleeping = false
	resumeStream := c.crowdsecMode == configuration.StreamMode || c.crowdsecMode == configuration.AloneMode
	if resumeStream && c.streamTimer == nil {
		// The timer's first poll runs now.
		c.streamTimer = startRetryPollTimer("stream", c.updateInterval, c.log, c.handleStreamTicker, c.streamRetryDelay)
	}
	if c.metricsInterval > 0 && c.metricsTimer == nil {
		c.metricsTimer = startPollTimer("metrics", c.metricsInterval, c.log, func() {
			c.handleMetricsTicker()
		})
	}
	c.mu.Unlock()
	c.log.Debug(MsgConnectionWaking, "incarnation", c.incarnation, "mode", c.crowdsecMode, "host", c.crowdsecHost, "reason", "waking")
}

// Mode is the fetch strategy this Client was opened with.
func (c *Client) Mode() string {
	if c == nil {
		return ""
	}
	return c.crowdsecMode
}

// Incarnation is unique per Client create.
func (c *Client) Incarnation() string {
	if c == nil {
		return ""
	}
	return c.incarnation
}

func (c *Client) bindIdentity(middlewareName, bindKey string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.middlewareName == "" {
		c.middlewareName = middlewareName
	}
	if c.sessionKey == "" {
		c.sessionKey = bindKey
	}
}

// StreamScopes are the opener extra names this Client polls (canonical ip,range plus extras).
func (c *Client) StreamScopes() []string {
	if c == nil {
		return nil
	}
	names := make([]string, 0, len(c.streamScopeSet))
	for name := range c.streamScopeSet {
		names = append(names, name)
	}
	return names
}

// StreamHealthy is true while stream polling is succeeding.
func (c *Client) StreamHealthy() bool {
	return atomic.LoadInt64(&c.isCrowdsecStreamHealthy) != 0
}

// StreamFetches is how many times this connection actually called the stream endpoint.
func (c *Client) StreamFetches() int64 {
	return atomic.LoadInt64(&c.streamFetches)
}

// openerCoversScope reports whether the stream poll asked for this decision scope.
func (c *Client) openerCoversScope(scope string) bool {
	if c.streamScopeSet == nil {
		return false
	}
	if _, ok := c.streamScopeSet[scope]; ok {
		return true
	}
	_, ok := c.streamScopeSet[strings.ToLower(scope)]
	return ok
}
