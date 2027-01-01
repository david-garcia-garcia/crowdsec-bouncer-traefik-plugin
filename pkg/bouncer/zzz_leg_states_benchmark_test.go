package bouncer

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ratelimit"
)

// allowingTestCounter is a ratelimit.Counter that allows every take and stores nothing.
type allowingTestCounter struct{}

// Take allows the hit.
func (allowingTestCounter) Take(context.Context, string, ratelimit.Limit) (ratelimit.Status, error) {
	return ratelimit.Status{Allowed: true}, nil
}

// allowingTestTransport answers every AppSec call with an allow, without a socket.
type allowingTestTransport struct{}

// RoundTrip answers {"action":"allow"}.
func (allowingTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"action":"allow"}`)), Request: req}, nil
}

// newLegStatesBenchmarkRouter is a router that uses the four legs and opens no socket: LAPI, the rate limit,
// and AppSec answer in process, and an action rule skips ModSec, which has its state noted all the same.
func newLegStatesBenchmarkRouter(b *testing.B, headerName string, observeOnly bool) *Bouncer {
	b.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	cfg := configuration.New()
	cfg.BouncerEnabled = true
	cfg.BouncerRemediationHeadersCustomName = headerName
	cfg.BouncerObserveOnly = observeOnly
	cfg.BouncerActionRules = matchAllRule("no-modsec", httprule.ActionBypassModsec)
	cfg.RateLimitBuckets = []ratelimit.BucketRule{perIPTestBucket("per-ip", 100)}
	trusted, err := configuration.NewTrustedIPCheckers(cfg, log)
	if err != nil {
		b.Fatal(err)
	}
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	router, err := New(next, "router", cfg, trusted, Subscriptions{LAPI: true, RateLimit: true, AppSec: true, ModSec: true}, log)
	if err != nil {
		b.Fatal(err)
	}
	lapiClient, store := lapi.NewTestClient(log)
	lapiClient.SetStreamHealthyForTest(true)
	store.MarkStreamReady()
	bindTestLAPI(router, lapiClient)
	rateLimitClient, err := ratelimit.NewTestClient(testRateLimitOwnerSettings(cfg), allowingTestCounter{})
	if err != nil {
		b.Fatal(err)
	}
	bindTestRateLimit(router, rateLimitClient)
	bindTestAppSec(router, appsec.NewTestClient(&url.URL{Scheme: "http", Host: "appsec"}, &http.Client{Transport: allowingTestTransport{}}, log))
	router.modsecLeg.subscribed = true
	return router
}

// BenchmarkServeHTTP_legStates serves one allowed request on a router that uses the four legs: without a header
// name, with one, and with one while everything observes.
func BenchmarkServeHTTP_legStates(b *testing.B) {
	for _, mode := range []struct {
		name, headerName string
		observeOnly      bool
	}{
		{name: "no header name"},
		{name: "header name", headerName: legStatesHeader},
		{name: "header name, observe only", headerName: legStatesHeader, observeOnly: true},
	} {
		b.Run(mode.name, func(b *testing.B) {
			router := newLegStatesBenchmarkRouter(b, mode.headerName, mode.observeOnly)
			req := legStatesRequest(http.MethodGet, "/")
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				router.ServeHTTP(httptest.NewRecorder(), req)
			}
		})
	}
}
