package lapi

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionstore"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

// newTestHangingLAPI is a LAPI whose stream GET stays unanswered until release is called.
// Every other route answers at once.
func newTestHangingLAPI(t *testing.T) (string, func()) {
	t.Helper()
	gate := make(chan struct{})
	var released int64
	release := func() {
		if atomic.CompareAndSwapInt64(&released, 0, 1) {
			close(gate)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if strings.Contains(req.URL.Path, "stream") {
			<-gate
		}
		_, _ = rw.Write([]byte(`{"new":[],"deleted":[]}`))
	}))
	t.Cleanup(server.Close)
	t.Cleanup(release) // runs before server.Close, which waits for the open GET
	return testHostOf(t, server), release
}

func testHostOf(t *testing.T, server *httptest.Server) string {
	t.Helper()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Host
}

// openTimed opens the connection on the process table and returns how long Open took.
func openTimed(t *testing.T, cfg *configuration.Config, log *slog.Logger) (*Client, time.Duration) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	started := time.Now()
	client, err := Open(ctx, cfg, log, "router", "test")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return client, time.Since(started)
}

func resetTestReclaim(t *testing.T) {
	t.Helper()
	reclaim.ResetForTestWith(0)
	t.Cleanup(reclaim.ResetForTest)
}

// TestOpen_startupWaitRetriesUntilLAPIAnswers fails if Open returns before the first sync, or if
// the retry after a failed poll waits the normal 60 s.
func TestOpen_startupWaitRetriesUntilLAPIAnswers(t *testing.T) {
	resetTestReclaim(t)
	server, hits := testFailThenServeStreamLAPI(t, 2)
	cfg := testStreamConfig(testHostOf(t, server), 0)
	cfg.LapiStreamStartupWaitSeconds = 30

	client, took := openTimed(t, cfg, logger.New("ERROR"))
	if client.decisionStore.StreamReady() == 0 || !client.StreamHealthy() {
		t.Fatalf("Open returned with ready=%d healthy=%t, want a finished sync", client.decisionStore.StreamReady(), client.StreamHealthy())
	}
	if got := atomic.LoadInt64(hits); got != 3 {
		t.Fatalf("stream polls=%d, want 3 (two failures, then the sync)", got)
	}
	if took > 15*time.Second {
		t.Fatalf("Open took %s, want about 2 s", took)
	}
	if got := client.streamRetryDelay(); got != failedPollRetry {
		t.Fatalf("retry delay after the wait=%s, want %s", got, failedPollRetry)
	}
}

// TestOpen_startupWaitEndsAtTheDeadline fails if an unanswered poll holds Open past the limit, or
// if the stream then still counts as healthy. The same poll succeeding later must restore it.
func TestOpen_startupWaitEndsAtTheDeadline(t *testing.T) {
	resetTestReclaim(t)
	host, release := newTestHangingLAPI(t)
	cfg := testStreamConfig(host, 0)
	cfg.LapiStreamStartupWaitSeconds = 1
	log, sink := newTestLogSink(slog.LevelWarn)

	client, took := openTimed(t, cfg, log)
	if took < time.Second || took > 10*time.Second {
		t.Fatalf("Open took %s, want about 1 s", took)
	}
	if client.StreamHealthy() {
		t.Fatal("the stream must be unhealthy when the wait ran out")
	}
	if got := strings.Count(sink.String(), MsgStartupWaitTimedOut); got != 1 {
		t.Fatalf("%q logged %d times, want 1", MsgStartupWaitTimedOut, got)
	}
	release()
	waitStreamHealthy(t, client, true)
}

// TestOpen_startupWaitKeepsHealthyWhenUnhealthyIsOff proves lapiUpdateMaxFailure -1 also holds at
// the deadline.
func TestOpen_startupWaitKeepsHealthyWhenUnhealthyIsOff(t *testing.T) {
	resetTestReclaim(t)
	host, _ := newTestHangingLAPI(t)
	cfg := testStreamConfig(host, 0)
	cfg.LapiStreamStartupWaitSeconds = 1
	cfg.LapiUpdateMaxFailure = -1

	client, _ := openTimed(t, cfg, logger.New("ERROR"))
	if !client.StreamHealthy() {
		t.Fatal("lapiUpdateMaxFailure -1 must never mark the stream unhealthy")
	}
}

// TestOpen_startupWaitIsSharedByTheConnection fails if a second constructor for the same Client
// starts a wait of its own: with N routers, startup would take N times the limit.
func TestOpen_startupWaitIsSharedByTheConnection(t *testing.T) {
	resetTestReclaim(t)
	host, _ := newTestHangingLAPI(t)
	cfg := testStreamConfig(host, 0)
	cfg.LapiStreamStartupWaitSeconds = 1

	first, _ := openTimed(t, cfg, logger.New("ERROR"))
	second, took := openTimed(t, cfg, logger.New("ERROR"))
	if first != second {
		t.Fatal("the same configuration must share one Client")
	}
	if took > 500*time.Millisecond {
		t.Fatalf("second Open took %s after the deadline, want no wait", took)
	}
}

// TestOpen_doesNotWait covers the configurations that must not hold the constructor.
func TestOpen_doesNotWait(t *testing.T) {
	cases := []struct {
		name string
		edit func(cfg *configuration.Config)
	}{
		{name: "default 0", edit: func(*configuration.Config) {}},
		{name: "live", edit: func(cfg *configuration.Config) {
			cfg.LapiMode = configuration.LiveMode
			cfg.LapiStreamStartupWaitSeconds = 30
		}},
		{name: "none", edit: func(cfg *configuration.Config) {
			cfg.LapiMode = configuration.NoneMode
			cfg.LapiStreamStartupWaitSeconds = 30
		}},
	}
	for _, waitCase := range cases {
		t.Run(waitCase.name, func(t *testing.T) {
			resetTestReclaim(t)
			host, _ := newTestHangingLAPI(t)
			cfg := testStreamConfig(host, 0)
			waitCase.edit(cfg)
			client, took := openTimed(t, cfg, logger.New("ERROR"))
			if client.startup.open() || took > 5*time.Second {
				t.Fatalf("Open took %s with an open wait=%t, want no wait", took, client.startup.open())
			}
		})
	}
}

// TestNew_startupWaitSkippedOverASyncedStore proves a new Client over a warm store does not wait.
func TestNew_startupWaitSkippedOverASyncedStore(t *testing.T) {
	host, _ := newTestHangingLAPI(t)
	cfg := testStreamConfig(host, 0)
	cfg.LapiStreamStartupWaitSeconds = 30
	store := decisionstore.NewMemory(logger.New("ERROR"))
	store.MarkStreamReady()
	client, err := New(cfg, logger.New("ERROR"), "test", store, "router", "bind")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	if client.startup.open() {
		t.Fatal("a store that already synced must not open a wait")
	}
}

// TestClient_closeEndsTheStartupWait fails if Close leaves a constructor blocked until the deadline.
func TestClient_closeEndsTheStartupWait(t *testing.T) {
	host, _ := newTestHangingLAPI(t)
	cfg := testStreamConfig(host, 0)
	cfg.LapiStreamStartupWaitSeconds = 3600
	client, err := New(cfg, logger.New("ERROR"), "test", decisionstore.NewMemory(logger.New("ERROR")), "router", "bind")
	if err != nil {
		t.Fatal(err)
	}
	blocked := make(chan struct{})
	go func() {
		client.startup.block()
		close(blocked)
	}()
	client.Close()
	select {
	case <-blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("Close must end the startup wait")
	}
}

// TestStartupWait_firstEndWins fails if a deadline after the sync, or a second end, runs its hook.
func TestStartupWait_firstEndWins(t *testing.T) {
	var expired, synced int64
	wait := newStartupWait(time.Hour, func() { atomic.AddInt64(&expired, 1) })
	wait.end(func() { atomic.AddInt64(&synced, 1) })
	wait.end(func() { atomic.AddInt64(&synced, 1) })
	wait.deadline.Reset(0)
	time.Sleep(50 * time.Millisecond)
	if atomic.LoadInt64(&expired) != 0 || atomic.LoadInt64(&synced) != 1 {
		t.Fatalf("expired=%d synced=%d, want 0 and 1", expired, synced)
	}
	wait.block()
}

func testAloneWaitConfig(host string, waitSeconds int64) *configuration.Config {
	cfg := testStreamConfig(host, 0)
	cfg.LapiMode = configuration.AloneMode
	cfg.LapiKey = ""
	cfg.LapiCapiMachineID = "machine"
	cfg.LapiCapiPassword = "secret"
	cfg.LapiUpdateIntervalSeconds = 7200
	cfg.LapiStreamStartupWaitSeconds = waitSeconds
	return cfg
}

// TestOpen_aloneHangingLoginIsInsideTheLimit fails if the constructor logs in to CAPI itself: that
// login does not answer, so Open would return only after lapiStreamTimeout (60 s).
func TestOpen_aloneHangingLoginIsInsideTheLimit(t *testing.T) {
	resetTestReclaim(t)
	gate := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-gate }))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(gate) }) // runs before server.Close, which waits for the open login

	client, took := openTimed(t, testAloneWaitConfig(testHostOf(t, server), 1), logger.New("ERROR"))
	if took > 20*time.Second {
		t.Fatalf("Open took %s, want about 1 s", took)
	}
	if client.StreamHealthy() {
		t.Fatal("the stream must be unhealthy when the wait ran out")
	}
}

// TestOpen_aloneWaitSyncs proves the first poll logs in and syncs within the wait.
func TestOpen_aloneWaitSyncs(t *testing.T) {
	resetTestReclaim(t)
	capi := newTestCapiOutage(t)
	atomic.StoreInt64(&capi.up, 1)
	client, _ := openTimed(t, testAloneWaitConfig(capi.host, 30), logger.New("ERROR"))
	if atomic.LoadInt64(&capi.streamHits) != 1 || !client.StreamHealthy() {
		t.Fatalf("stream pulls=%d healthy=%t, want a finished sync", atomic.LoadInt64(&capi.streamHits), client.StreamHealthy())
	}
}

// TestNew_warnsWhenTheWaitOutlastsTheReclaimGrace covers the WARN on both sides of the limit.
func TestNew_warnsWhenTheWaitOutlastsTheReclaimGrace(t *testing.T) {
	for _, graceCase := range []struct {
		wait int64
		want bool
	}{{wait: 29, want: false}, {wait: 30, want: true}} {
		host, _ := newTestHangingLAPI(t)
		cfg := testStreamConfig(host, 0)
		cfg.ReclaimGraceSeconds = 30
		cfg.LapiStreamStartupWaitSeconds = graceCase.wait
		log, sink := newTestLogSink(slog.LevelWarn)
		client, err := New(cfg, log, "test", decisionstore.NewMemory(logger.New("ERROR")), "router", "bind")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		if got := strings.Contains(sink.String(), MsgStartupWaitOutlastsGrace); got != graceCase.want {
			t.Fatalf("wait %d s with a 30 s grace: warned=%t, want %t", graceCase.wait, got, graceCase.want)
		}
	}
}

// TestOwnershipKey_startupWaitIsNotAnIdentity proves changing only the wait keeps the connection.
func TestOwnershipKey_startupWaitIsNotAnIdentity(t *testing.T) {
	cfg := testStreamConfig("lapi.example:8080", 0)
	before := OwnershipKey(cfg, "router")
	cfg.LapiStreamStartupWaitSeconds = 30
	if OwnershipKey(cfg, "router") != before {
		t.Fatal("lapiStreamStartupWaitSeconds must not be on the ownership key")
	}
}
