package lapi

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
)

// startupPollRetry is the wait after a failed stream poll while a startup wait is open, so a LAPI
// that starts together with Traefik is picked up within the wait.
const startupPollRetry = time.Second

// startupWait holds Open until the first stream sync, for at most lapiStreamStartupWaitSeconds.
// It belongs to the Client, not to one Open: Traefik builds the middleware once per router, and
// every Open of this Client shares the one deadline.
// It is a WaitGroup because pkg/lapi has no select (see pollTimer).
type startupWait struct {
	mu       sync.Mutex
	over     bool
	ended    sync.WaitGroup
	deadline *time.Timer
}

// newStartupWait opens a wait. When limit passes first, expired runs and the wait ends.
func newStartupWait(limit time.Duration, expired func()) *startupWait {
	wait := &startupWait{}
	wait.ended.Add(1)
	// Hold mu so a deadline that fires at once cannot run before the timer is assigned.
	wait.mu.Lock()
	defer wait.mu.Unlock()
	wait.deadline = time.AfterFunc(limit, func() { wait.end(expired) })
	return wait
}

// end closes the wait, running last first. Later calls do nothing. Nil-safe.
func (w *startupWait) end(last func()) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.over {
		return
	}
	w.over = true
	w.deadline.Stop()
	if last != nil {
		last()
	}
	w.ended.Done()
}

// open reports whether the wait has not ended. Nil-safe.
func (w *startupWait) open() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.over
}

// block returns when the wait has ended. Nil-safe.
func (w *startupWait) block() {
	if w == nil {
		return
	}
	w.ended.Wait()
}

// startupWaitLimit is how long opening this connection may wait for its first stream sync,
// or 0 in a mode without a stream.
func startupWaitLimit(config *configuration.Config) time.Duration {
	if config.LapiMode != configuration.StreamMode && config.LapiMode != configuration.AloneMode {
		return 0
	}
	return time.Duration(config.LapiStreamStartupWaitSeconds) * time.Second
}

// openStartupWait starts the wait for a store that has no finished sync yet.
// Traefik releases the previous configuration's connections before it builds the next one, so on a
// reload a wait as long as the reclaim grace closes connections the previous routes still use: WARN.
func (c *Client) openStartupWait(config *configuration.Config) {
	limit := startupWaitLimit(config)
	if limit <= 0 || c.decisionStore == nil || c.decisionStore.StreamReady() != 0 {
		return
	}
	if grace := time.Duration(config.ReclaimGraceSeconds) * time.Second; limit >= grace {
		c.log.Warn(MsgStartupWaitOutlastsGrace, "wait", limit.String(), "reclaimGrace", grace.String())
	}
	c.startup = newStartupWait(limit, func() { c.startupWaitExpired(limit) })
}

// startupWaitExpired marks the stream unhealthy, so the failure action covers clients without a
// known decision until a poll succeeds. lapiUpdateMaxFailure -1 never marks it unhealthy.
func (c *Client) startupWaitExpired(limit time.Duration) {
	if c.updateMaxFailure != -1 {
		atomic.StoreInt64(&c.isCrowdsecStreamHealthy, 0)
	}
	c.log.Warn(MsgStartupWaitTimedOut, "mode", c.crowdsecMode, "host", c.crowdsecHost, "waited", limit.String(), "isCrowdsecStreamHealthy", c.StreamHealthy())
}

// streamRetryDelay is the wait after a failed stream poll.
func (c *Client) streamRetryDelay() time.Duration {
	interval := time.Duration(c.updateInterval) * time.Second
	if c.startup.open() && startupPollRetry < interval {
		return startupPollRetry
	}
	return failedPollDelay(interval)
}
