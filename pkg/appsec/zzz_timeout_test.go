package appsec

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

func TestOpen_AppsecOverrideAdoptsTimeout(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	ctx := context.Background()
	firstCfg := testAppsecConfig("127.0.0.1:1")
	firstCfg.AppsecHTTPTimeout = "10s"
	secondCfg := testAppsecConfig("127.0.0.1:1")
	secondCfg.AppsecHTTPTimeout = "30s"

	first, err := Open(ctx, firstCfg, slog.Default(), "first", "test")
	if err != nil {
		t.Fatal(err)
	}
	second, err := Open(ctx, secondCfg, slog.Default(), "second", "test")
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("AppSec override-only New must open a new Client")
	}
}

func TestQuery_HangHonorsAppsecOverride(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	// Never Accept: Query must give up after appsecHttpTimeout, a sub-second value here.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	cfg := testAppsecConfig(listener.Addr().String())
	cfg.AppsecHTTPTimeout = "300ms"
	cfg.BouncerAppsecFailureAction = configuration.FailureActionPassthrough
	client, err := Open(context.Background(), cfg, slog.Default(), "hang", "test")
	if err != nil {
		t.Fatal(err)
	}

	started := time.Now()
	decision, queryErr := client.Query(buildTestRequest(), Policy{
		FailureAction: configuration.FailureActionPassthrough,
	}, nil)
	elapsed := time.Since(started)
	if queryErr != nil {
		t.Fatalf("passthrough Query err = %v", queryErr)
	}
	if decision == nil || decision.Action != ActionAllow {
		t.Fatalf("passthrough hang: %+v", decision)
	}
	if elapsed >= time.Second {
		t.Fatalf("Query took %v, want about 300ms (appsecHttpTimeout)", elapsed)
	}
}
