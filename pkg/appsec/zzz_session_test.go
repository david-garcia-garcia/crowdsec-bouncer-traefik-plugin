package appsec

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

func TestOpen_P1MiddlewareNameSplitsClient(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	cfg := testAppsecConfig("127.0.0.1:1")
	ctx := context.Background()
	first, err := Open(ctx, cfg, slog.Default(), "first", "test")
	if err != nil {
		t.Fatal(err)
	}
	second, err := Open(ctx, cfg, slog.Default(), "second", "test")
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("P1: distinct middleware names must be two Clients")
	}
}

func TestOpen_P2KnobChangeSplitsClient(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })
	ctx := context.Background()
	base := testAppsecConfig("127.0.0.1:1")
	first, err := Open(ctx, base, slog.Default(), "same", "test")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		mut  func(*configuration.Config)
	}{
		{name: "scheme", mut: func(c *configuration.Config) { c.AppsecScheme = "https" }},
		{name: "host", mut: func(c *configuration.Config) { c.AppsecHost = "127.0.0.1:2" }},
		{name: "path", mut: func(c *configuration.Config) { c.AppsecPath = "/waf" }},
		{name: "key", mut: func(c *configuration.Config) { c.AppsecKey = "other" }},
		{name: "bodyLimit", mut: func(c *configuration.Config) { c.AppsecBodyLimit = 200 }},
		{name: "bodyReadTimeout", mut: func(c *configuration.Config) { c.AppsecBodyReadTimeout = "5s" }},
		{name: "tls", mut: func(c *configuration.Config) { c.AppsecTLSInsecureVerify = false }},
		{name: "timeout", mut: func(c *configuration.Config) { c.AppsecHTTPTimeout = "30s" }},
		{name: "maxConnections", mut: func(c *configuration.Config) { c.AppsecMaxConnections = 7 }},
		{name: "queue", mut: func(c *configuration.Config) { c.AppsecQueueEnabled = true }},
		{name: "backoff", mut: func(c *configuration.Config) { c.AppsecUnhealthyBackOffPeriodSecs = 30 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testAppsecConfig("127.0.0.1:1")
			tc.mut(cfg)
			second, err := Open(ctx, cfg, slog.Default(), "same", "test")
			if err != nil {
				t.Fatal(err)
			}
			if first == second {
				t.Fatalf("P2: %s change must open a new Client", tc.name)
			}
		})
	}
}

// TestKey_nonPositiveBodyLimitIsTheDefaultIdentity proves appsecBodyLimit 0, -1, and omitted share one
// Client after Prepare: all three mean the 10 MiB cap.
func TestKey_nonPositiveBodyLimitIsTheDefaultIdentity(t *testing.T) {
	keyFor := func(limit *int64) string {
		cfg := configuration.New()
		cfg.AppsecEnabled = true
		cfg.AppsecKey = "k"
		cfg.AppsecScheme = "http"
		if limit != nil {
			cfg.AppsecBodyLimit = *limit
		}
		if err := Prepare(cfg, slog.Default(), "router"); err != nil {
			t.Fatal(err)
		}
		return Key(cfg, "router")
	}
	zero, negative := int64(0), int64(-1)
	omitted := keyFor(nil)
	if keyFor(&zero) != omitted || keyFor(&negative) != omitted {
		t.Fatal("appsecBodyLimit 0 and -1 must hash like the omitted default")
	}
}

func TestOpen_P3SameMiddlewareAndKnobsWake(t *testing.T) {
	reclaim.ResetForTestWith(500 * time.Millisecond)
	t.Cleanup(func() { reclaim.ResetForTest() })

	cfg := testAppsecConfig("127.0.0.1:1")
	ctx, cancel := context.WithCancel(context.Background())
	first, err := Open(ctx, cfg, slog.Default(), "same", "test")
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		first.mu.Lock()
		sleeping := first.sleeping
		first.mu.Unlock()
		if sleeping {
			break
		}
		time.Sleep(time.Millisecond)
	}
	second, err := Open(context.Background(), testAppsecConfig("127.0.0.1:1"), slog.Default(), "same", "test")
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("P3: same middleware and knobs must Wake the same Client")
	}
}

func TestOpen_P4OmittedSchemeFollowsLAPI(t *testing.T) {
	httpCfg := testAppsecConfig("127.0.0.1:1")
	httpCfg.AppsecScheme = ""
	httpCfg.LapiScheme = "http"
	_ = Prepare(httpCfg, slog.Default(), "")
	httpsFromLAPI := testAppsecConfig("127.0.0.1:1")
	httpsFromLAPI.AppsecScheme = ""
	httpsFromLAPI.LapiScheme = "https"
	_ = Prepare(httpsFromLAPI, slog.Default(), "")
	httpsExplicit := testAppsecConfig("127.0.0.1:1")
	httpsExplicit.AppsecScheme = "https"
	httpsExplicit.LapiScheme = "http"
	_ = Prepare(httpsExplicit, slog.Default(), "")
	if Key(httpCfg, "mw") == Key(httpsFromLAPI, "mw") {
		t.Fatal("P4: omitted scheme following LAPI https must change the AppSec key")
	}
	if Key(httpsFromLAPI, "mw") != Key(httpsExplicit, "mw") {
		t.Fatal("P4: inherited https and explicit https must share the AppSec key")
	}
}

func TestKey_TimeoutKnobsChangeIdentity(t *testing.T) {
	base := testAppsecConfig("127.0.0.1:1")
	timeouts := testAppsecConfig("127.0.0.1:1")
	timeouts.AppsecHTTPTimeout = "30s"
	if Key(base, "mw") == Key(timeouts, "mw") {
		t.Fatal("HTTP timeout knobs must change AppSec Key")
	}
	bodyRead := testAppsecConfig("127.0.0.1:1")
	bodyRead.AppsecBodyReadTimeout = "5s"
	if Key(base, "mw") == Key(bodyRead, "mw") {
		t.Fatal("a body read timeout change must change AppSec Key")
	}
}

// TestKey_TimeoutsAreParsed proves the identity holds parsed durations: the same value written
// another way keeps the Key.
func TestKey_TimeoutsAreParsed(t *testing.T) {
	base := testAppsecConfig("127.0.0.1:1")
	base.AppsecHTTPTimeout = "2s"
	same := testAppsecConfig("127.0.0.1:1")
	same.AppsecHTTPTimeout = "2000ms"
	same.AppsecBodyReadTimeout = "0.5m"
	if Key(base, "mw") != Key(same, "mw") {
		t.Fatal("2s / 2000ms and 30s / 0.5m must give the same AppSec Key")
	}
}
