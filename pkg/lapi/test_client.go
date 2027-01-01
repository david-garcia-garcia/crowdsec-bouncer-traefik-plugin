package lapi

import (
	"fmt"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionstore"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// NewTestClient returns an in-memory Client with a memory DecisionStore.
// Its incarnation is set as New sets it, so a bouncer binding tells it apart from nil.
func NewTestClient(log *slog.Logger) (*Client, *decisionstore.Store) {
	store := decisionstore.NewMemory(log)
	client := &Client{decisionStore: store, log: log, crowdsecMode: configuration.StreamMode}
	client.incarnation = fmt.Sprintf("%p", client)
	return client, store
}

// SetCrowdsecModeForTest sets crowdsecMode for tests that bind a client onto a bouncer.
func (c *Client) SetCrowdsecModeForTest(mode string) {
	if c == nil {
		return
	}
	c.crowdsecMode = mode
}

// newTestRangeClient is a stream-mode memory Client plus its DecisionStore.
func newTestRangeClient(t *testing.T) (*Client, *decisionstore.Store) {
	t.Helper()
	client, store := NewTestClient(logger.New("ERROR"))
	client.crowdsecMode = configuration.StreamMode
	return client, store
}

func newTestRedisStore(t *testing.T, host string, readHosts []string, prefix string) *decisionstore.Store {
	t.Helper()
	store := decisionstore.NewRedis(logger.New("ERROR"), host, readHosts, "", "", prefix)
	t.Cleanup(store.Close)
	return store
}

// AttachTestInternStore wires a memory decision store so tests can intern origins.
func AttachTestInternStore(client *Client) *decisionstore.Store {
	store := decisionstore.NewMemory(client.log)
	client.decisionStore = store
	return store
}

// SeedLiveSnapshotForTest publishes one stream/alone memory slot for bouncer tests.
func SeedLiveSnapshotForTest(store *decisionstore.Store, key, kind, origin string, durationSec int64) {
	store.SeedSlotForTest(decisionstore.Decision{
		Scope: decisionscope.ScopeIP, Value: key, Kind: kind, Origin: origin, DurationSec: durationSec,
	})
}

// AttachTestMetricsReporter wires a stream-mode reporter so tests can read IncDropped.
func AttachTestMetricsReporter(client *Client) {
	client.crowdsecMode = configuration.StreamMode
	client.metricsReporter = newMetricsReporter(client, time.Now())
}

// SetStreamHealthyForTest sets stream health for bouncer tests.
func (c *Client) SetStreamHealthyForTest(healthy bool) {
	if c == nil {
		return
	}
	if healthy {
		atomic.StoreInt64(&c.isCrowdsecStreamHealthy, 1)
		return
	}
	atomic.StoreInt64(&c.isCrowdsecStreamHealthy, 0)
}

// ClosedForTest reports whether Close has run on this incarnation.
func (c *Client) ClosedForTest() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// SleepingForTest reports whether Sleep has run and Close has not.
func (c *Client) SleepingForTest() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sleeping && !c.closed
}

// StartPollTimerForTest starts the production Client poll timer so a Yaegi program can drive
// many of them. The returned func stops that timer.
func StartPollTimerForTest(interval time.Duration, work func()) func() {
	poll := startPollTimerEvery("test", interval, discardLoggerForTest(), work)
	return func() { poll.stop() }
}

// discardLoggerForTest returns a logger that drops all output, for tests that do not read logs.
func discardLoggerForTest() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// TestDroppedCount is the current window dropped count for origin+ipType+remediation.
func (c *Client) TestDroppedCount(origin, ipType, remediation string) int64 {
	if c == nil || c.metricsReporter == nil {
		return 0
	}
	key := usageMetricKey{
		name:        usageMetricDropped,
		unit:        "request",
		origin:      origin,
		ipType:      ipType,
		remediation: remediation,
	}
	c.metricsReporter.metricsMu.Lock()
	defer c.metricsReporter.metricsMu.Unlock()
	return c.metricsReporter.windowCounters[key]
}

// TestDroppedByteCount is the current window dropped byte count for origin+ipType (no remediation label).
func (c *Client) TestDroppedByteCount(origin, ipType string) int64 {
	if c == nil || c.metricsReporter == nil {
		return 0
	}
	key := usageMetricKey{
		name:   usageMetricDropped,
		unit:   "byte",
		origin: origin,
		ipType: ipType,
	}
	c.metricsReporter.metricsMu.Lock()
	defer c.metricsReporter.metricsMu.Unlock()
	return c.metricsReporter.windowCounters[key]
}

// TestDroppedTotal is every dropped request and dropped byte of the current window, whatever the labels.
func (c *Client) TestDroppedTotal() int64 {
	if c == nil || c.metricsReporter == nil {
		return 0
	}
	c.metricsReporter.metricsMu.Lock()
	defer c.metricsReporter.metricsMu.Unlock()
	var total int64
	for key, count := range c.metricsReporter.windowCounters {
		if key.name == usageMetricDropped {
			total += count
		}
	}
	return total
}

// TestProcessedCount is the processed count for ipType (ipv4 or ipv6) since the last report.
func (c *Client) TestProcessedCount(ipType string) int64 {
	if c == nil || c.metricsReporter == nil {
		return 0
	}
	switch ipType {
	case "ipv4":
		return atomic.LoadInt64(&c.metricsReporter.processedIPv4)
	case "ipv6":
		return atomic.LoadInt64(&c.metricsReporter.processedIPv6)
	default:
		return atomic.LoadInt64(&c.metricsReporter.processedUnknown)
	}
}
