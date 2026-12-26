package lapi

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	configuration "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionstore"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// Stream is the body returned from Crowdsec Stream LAPI.
type Stream struct {
	Deleted []Decision `json:"deleted"`
	New     []Decision `json:"new"`
}

// startStream starts the stream poll timer, whose first poll runs now, for stream and alone modes.
// A failed CAPI login in alone mode is logged and does not fail New: the polls log in again,
// and until one succeeds the stream-health rules and bouncerLapiFailureAction apply.
// With a startup wait, only the polls log in, so the login counts against the limit.
func (c *Client) startStream(config *configuration.Config, log *slog.Logger) {
	if config.LapiMode != configuration.StreamMode && config.LapiMode != configuration.AloneMode {
		return
	}
	c.openStartupWait(startupWaitLimit(config))
	if config.LapiMode == configuration.AloneMode && c.startup == nil {
		if err := c.getToken(); err != nil {
			c.log.Error("startStream:getToken", "error", err)
		}
	}
	if c.decisionStore != nil {
		c.decisionStore.HydrateRange()
	}
	c.streamTimer = startRetryPollTimer("stream", config.LapiUpdateIntervalSeconds, log, c.handleStreamTicker, c.streamRetryDelay)
}

// handleStreamTicker runs one stream poll unless the store already owns a poll.
// Skip is session-scoped on DecisionStore (cursor+applied cache), not this Client.
// It reports whether the poll succeeded; a skipped poll did not, so the timer retries sooner.
func (c *Client) handleStreamTicker() bool {
	if c.decisionStore == nil || !c.decisionStore.TryBeginStreamPoll() {
		c.log.Warn("handleStreamTicker:skip", "reason", "inFlight")
		return false
	}
	defer c.decisionStore.EndStreamPoll()

	started := time.Now()
	startup := c.streamStartup()
	logger.Trace(c.log, "handleStreamTicker:poll",
		"startup", startup,
		"interval", c.updateInterval,
	)
	if err := c.handleStreamCache(); err != nil {
		updateFailure := atomic.LoadInt64(&c.updateFailure)
		healthy := atomic.LoadInt64(&c.isCrowdsecStreamHealthy) != 0
		c.log.Warn("handleStreamTicker",
			"startup", startup,
			"updateFailure", updateFailure,
			"isCrowdsecStreamHealthy", healthy,
			"durationMs", time.Since(started).Milliseconds(),
			"error", err,
		)
		if c.updateMaxFailure != -1 && updateFailure >= c.updateMaxFailure && healthy {
			atomic.StoreInt64(&c.isCrowdsecStreamHealthy, 0)
			c.log.Info(MsgStreamUnhealthy, "mode", c.crowdsecMode, "host", c.crowdsecHost, "reason", "unhealthy")
			c.log.Error("handleStreamTicker:error", "updateFailure", updateFailure, "error", err)
		}
		atomic.AddInt64(&c.updateFailure, 1)
		return false
	}
	if atomic.LoadInt64(&c.isCrowdsecStreamHealthy) == 0 {
		c.log.Info(MsgStreamHealthy, "mode", c.crowdsecMode, "host", c.crowdsecHost, "reason", "healthy")
	}
	// Healthy is set before the wait ends, so Open never returns a synced stream still marked unhealthy,
	// and under the wait's lock, so a deadline firing now cannot overwrite it.
	c.startup.end(func() { atomic.StoreInt64(&c.isCrowdsecStreamHealthy, 1) })
	atomic.StoreInt64(&c.isCrowdsecStreamHealthy, 1)
	atomic.StoreInt64(&c.updateFailure, 0)
	return true
}

// handleStreamCache GETs stream, applies the payload, and logs the finish line at DEBUG.
func (c *Client) handleStreamCache() error {
	started := time.Now()
	startup := c.streamStartup()
	newCount, deletedCount, pollErr := c.fetchAndApplyStreamDecisions()
	if pollErr != nil {
		return pollErr
	}
	c.log.Debug("handleStreamCache:updated",
		"startup", startup,
		"new", newCount,
		"deleted", deletedCount,
		"durationMs", time.Since(started).Milliseconds(),
		"fetches", atomic.LoadInt64(&c.streamFetches),
	)
	atomic.StoreInt64(&c.isCrowdsecStreamStartup, 0)
	c.decisionStore.MarkStreamReady()
	return nil
}

// ensureCapiToken logs in to CAPI when alone mode has no token yet, because the login at
// startup failed. A token that later expires is renewed by sendQuery on its 401.
func (c *Client) ensureCapiToken() error {
	if c.crowdsecMode != configuration.AloneMode {
		return nil
	}
	if current := c.currentTransport(); current == nil || current.key != "" {
		return nil
	}
	if err := c.getToken(); err != nil {
		return fmt.Errorf("handleStreamCache:getToken %w", err)
	}
	return nil
}

// fetchAndApplyStreamDecisions GETs the CrowdSec stream delta and writes it into the DecisionStore.
// Deleted is applied before New so a same-window replacement for the same IP or CIDR stays active.
// newCount and deletedCount are decisions written into the store, not raw payload length.
func (c *Client) fetchAndApplyStreamDecisions() (int, int, error) {
	streamRouteURL := url.URL{
		Scheme:   c.crowdsecScheme,
		Host:     c.crowdsecHost,
		Path:     c.crowdsecPath + c.crowdsecStreamRoute,
		RawQuery: c.streamQuery(),
	}
	if err := c.ensureCapiToken(); err != nil {
		return 0, 0, err
	}
	atomic.AddInt64(&c.streamFetches, 1)
	body, err := c.crowdsecQuery(streamRouteURL.String(), nil)
	if err != nil {
		return 0, 0, err
	}
	var stream Stream
	err = json.Unmarshal(body, &stream)
	if err != nil {
		return 0, 0, fmt.Errorf("handleStreamCache:parsingBody %w", err)
	}
	c.decisionStore.BeginTick()
	defer c.decisionStore.PublishTick(decisionstore.ElapsedNow())
	rangeUpserts := make(map[string]string)
	var rangeRemovals []string
	deletes := make([]decisionstore.Decision, 0)
	deletedCount := 0
	for _, decision := range stream.Deleted {
		if decisionscope.NormalizeScope(decision.Scope) == decisionscope.ScopeRange {
			if !c.deletedTypeClearsStore(decision.Type) {
				continue
			}
			if cidr := strings.TrimSpace(decision.Value); cidr != "" {
				rangeRemovals = append(rangeRemovals, cidr)
				deletedCount++
			}
			continue
		}
		stored, ok := c.streamDeleteItem(decision)
		if !ok {
			continue
		}
		deletedCount++
		deletes = append(deletes, stored)
		if len(deletes) >= decisionstore.PutManyChunk {
			c.decisionStore.DeleteMany(deletes)
			deletes = deletes[:0]
		}
	}
	c.decisionStore.DeleteMany(deletes)
	puts := make([]decisionstore.Decision, 0)
	newCount := 0
	for _, decision := range stream.New {
		duration, parseErr := time.ParseDuration(decision.Duration)
		if parseErr != nil {
			continue
		}
		if decisionscope.NormalizeScope(decision.Scope) == decisionscope.ScopeRange {
			if c.addRangeUpsert(decision, rangeUpserts) {
				newCount++
			}
			continue
		}
		// Sub-second CrowdSec durations become 0; stream write TTL is not clamped.
		stored, ok := c.streamPutItem(decision, int64(duration.Seconds()))
		if !ok {
			continue
		}
		newCount++
		puts = append(puts, stored)
		if len(puts) >= decisionstore.PutManyChunk {
			c.decisionStore.PutMany(puts)
			puts = puts[:0]
		}
	}
	c.decisionStore.PutMany(puts)
	// A range apply that could not read the shared index is a poll that did not finish.
	// isCrowdsecStreamStartup stays set so the retry asks for the full set again.
	if err := c.decisionStore.ApplyRangeBatch(rangeUpserts, rangeRemovals); err != nil {
		return 0, 0, fmt.Errorf("handleStreamCache:rangeIndex %w", err)
	}
	return newCount, deletedCount, nil
}

// addRangeUpsert records one Range New decision on upserts, or reports false when it is skipped:
// a value that is not a CIDR (TRACE) or a type the remediation fallback (ignore) does not store.
func (c *Client) addRangeUpsert(decision Decision, upserts map[string]string) bool {
	cidr := strings.TrimSpace(decision.Value)
	if decisionstore.RangeUpsertCIDR(cidr) == "" {
		c.traceInvalidValue(decisionscope.ScopeRange, decision.Value)
		return false
	}
	kind := c.ingestRemediationKind(decision.Type)
	if kind == "" {
		return false
	}
	upserts[cidr] = decisionstore.KindOriginString(kind, MetricsOrigin(decision.Origin, decision.Scenario))
	return true
}
