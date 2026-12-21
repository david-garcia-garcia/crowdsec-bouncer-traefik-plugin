// Package appsec is the reclaim value for one CrowdSec AppSec listener.
package appsec

import (
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/admission"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
)

const (
	// MsgInstanceStarted is the INFO create line for one AppSec Client incarnation.
	MsgInstanceStarted = "crowdsec appsec instance started"
	// MsgInstanceSleeping is the DEBUG line when the last subscriber leaves.
	MsgInstanceSleeping = "crowdsec appsec instance sleeping"
	// MsgInstanceWaking is the DEBUG line when a subscriber binds again.
	MsgInstanceWaking = "crowdsec appsec instance waking"
	// MsgInstanceClosed is the INFO line when the Client incarnation is closed.
	MsgInstanceClosed = "crowdsec appsec instance closed"
	// MsgBackoffStarted is the WARN line when the admission gate starts skipping AppSec.
	MsgBackoffStarted = "crowdsec appsec backoff started"
	// MsgBackoffEnded is the INFO line when an AppSec probe succeeds after a backoff.
	MsgBackoffEnded = "crowdsec appsec backoff ended"
)

// gateKey is the admission leg name and gate key.
const gateKey = "appsec"

// Client owns the AppSec HTTP round-trip for one listener identity.
type Client struct {
	mu sync.Mutex

	appsecScheme    string
	appsecHost      string
	appsecPath      string
	appsecBodyLimit int64
	bodyReadTimeout time.Duration
	transport       atomic.Value // *transport; not atomic.Pointer[T] (Yaegi v0.16)
	log             *slog.Logger
	pluginVersion   string
	middlewareName  string
	instanceName    string
	incarnation     string
	sessionKey      string
	closed          bool
	sleeping        bool
	gate            *admission.Gate
}

// Prepare resolves AppSec secrets on cfg when AppSec is enabled. Empty key/scheme copy from LAPI.
func Prepare(cfg *configuration.Config, log *slog.Logger, traefikName string) error {
	if !cfg.AppsecEnabled {
		return nil
	}
	// 0 or a negative appsecBodyLimit means the default cap, so all three hash to one identity.
	cfg.AppsecBodyLimit = configuration.EffectiveAppsecBodyLimit(cfg.AppsecBodyLimit)
	if strings.TrimSpace(cfg.AppsecInstanceName) == "" {
		cfg.AppsecInstanceName = traefikName
	}
	if cfg.AppsecKey == "" {
		cfg.AppsecKey = cfg.LapiKey
	}
	if cfg.AppsecScheme == "" {
		cfg.AppsecScheme = cfg.LapiScheme
	}
	apiAppsecKey, errAppsecKey := configuration.GetVariable(cfg, "AppsecKey")
	if errAppsecKey != nil {
		log.Info("Prepare:appsecKey fail to get AppsecKey and no client certificate setup", "error", errAppsecKey)
	} else {
		cfg.AppsecKey = apiAppsecKey
	}
	return nil
}

// New constructs an AppSec Client. Call Prepare first. Close releases idle HTTP.
func New(config *configuration.Config, log *slog.Logger, pluginVersion string, middlewareName, bindKey string) (*Client, error) {
	log = log.With(
		"traefikName", middlewareName,
		"instanceName", config.AppsecInstanceName,
		"leg", "appsec",
		"sessionKey", bindKey,
	)
	next, err := newTransport(config, log)
	if err != nil {
		log.Error("New:getTLSConfigCrowdsec fail to get tlsAppsecConfig", "error", err)
		return nil, err
	}
	bodyReadTimeout, err := configuration.AppsecBodyReadTimeoutDuration(config)
	if err != nil {
		return nil, err
	}
	gate, err := admission.New(admission.Config{
		Leg:        gateKey,
		PeriodSecs: config.AppsecUnhealthyBackOffPeriodSecs,
		MsgStarted: MsgBackoffStarted,
		MsgEnded:   MsgBackoffEnded,
	}, log)
	if err != nil {
		return nil, err
	}
	client := &Client{
		appsecScheme:    config.AppsecScheme,
		appsecHost:      config.AppsecHost,
		appsecPath:      config.AppsecPath,
		appsecBodyLimit: configuration.EffectiveAppsecBodyLimit(config.AppsecBodyLimit),
		bodyReadTimeout: bodyReadTimeout,
		middlewareName:  middlewareName,
		instanceName:    config.AppsecInstanceName,
		sessionKey:      bindKey,
		log:             log,
		pluginVersion:   pluginVersion,
		gate:            gate,
	}
	client.incarnation = fmt.Sprintf("%p", client)
	client.transport.Store(next)
	client.log.Info(MsgInstanceStarted, "incarnation", client.incarnation, "reason", "started")
	return client, nil
}

// Close releases the admission gate and idle AppSec HTTP. Safe to call more than once.
func (c *Client) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.sleeping = false
	current := c.currentTransport()
	gate := c.gate
	c.mu.Unlock()
	gate.Close()
	if current != nil {
		closeIdle(current.httpClient)
	}
	c.log.Info(MsgInstanceClosed, "incarnation", c.incarnation, "reason", "closed")
}

// Sleep logs DEBUG and marks the incarnation asleep. AppSec has no tickers.
func (c *Client) Sleep() {
	c.mu.Lock()
	if c.closed || c.sleeping {
		c.mu.Unlock()
		return
	}
	c.sleeping = true
	c.mu.Unlock()
	c.log.Debug(MsgInstanceSleeping, "incarnation", c.incarnation, "reason", "sleeping")
}

// Wake logs DEBUG after Sleep. AppSec has no tickers.
func (c *Client) Wake() {
	c.mu.Lock()
	if c.closed || !c.sleeping {
		c.mu.Unlock()
		return
	}
	c.sleeping = false
	c.mu.Unlock()
	c.log.Debug(MsgInstanceWaking, "incarnation", c.incarnation, "reason", "waking")
}

// BodyReadTimeout is appsecBodyReadTimeout: the total time this Client waits for a body without
// Content-Length. The bouncer logs it when the deadline blocks a request.
func (c *Client) BodyReadTimeout() time.Duration {
	return c.bodyReadTimeout
}

// Incarnation is unique per Client create.
func (c *Client) Incarnation() string {
	if c == nil {
		return ""
	}
	return c.incarnation
}

// GateForTest is the admission gate, or nil when backoff is off.
func (c *Client) GateForTest() *admission.Gate {
	if c == nil {
		return nil
	}
	return c.gate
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
