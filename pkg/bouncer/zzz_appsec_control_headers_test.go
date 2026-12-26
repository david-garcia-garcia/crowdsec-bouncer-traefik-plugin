package bouncer

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"text/template"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// appsecTransactionHeaderForTest is the AppSec header that carries CrowdSec's request_uuid.
const appsecTransactionHeaderForTest = "X-Crowdsec-Appsec-Transaction-Id"

// appsecListenerForTest is an AppSec listener that records the headers of the last request and answers body with status.
type appsecListenerForTest struct {
	mu     sync.Mutex
	header http.Header
}

// lastHeader returns the headers of the last AppSec request, or nil when none arrived.
func (listener *appsecListenerForTest) lastHeader() http.Header {
	listener.mu.Lock()
	defer listener.mu.Unlock()
	return listener.header
}

// startAppsecListenerForTest serves status and body for every AppSec request and records its headers.
func startAppsecListenerForTest(t *testing.T, status int, body string) (*appsecListenerForTest, *appsec.Client) {
	t.Helper()
	listener := &appsecListenerForTest{}
	server := connectiontest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		listener.mu.Lock()
		listener.header = req.Header.Clone()
		listener.mu.Unlock()
		rw.WriteHeader(status)
		_, _ = rw.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return listener, appsec.NewTestClient(serverURL, server.Client(), logger.New("ERROR"))
}

// newAppsecHeaderTestRouter builds a router through New and records the headers next receives.
// received is nil until next runs.
func newAppsecHeaderTestRouter(t *testing.T, cfg *configuration.Config, subscriptions Subscriptions) (*Bouncer, *http.Header) {
	t.Helper()
	var received http.Header
	next := http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) { received = req.Header.Clone() })
	b, err := New(next, "router", cfg, trustedIPCheckers(t, cfg), subscriptions, logger.New("ERROR"))
	if err != nil {
		t.Fatal(err)
	}
	return b, &received
}

// requestWithAppsecHeadersForTest carries a canonical and a non-canonical AppSec header plus X-Custom.
func requestWithAppsecHeadersForTest() *http.Request {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil)
	req.Header.Set("X-Crowdsec-Appsec-Foo", "bar")
	req.Header["x-crowdsec-appsec-transaction-id"] = []string{"noncanonical"}
	req.Header.Set("X-Custom", "1")
	return req
}

// assertNoAppsecHeaderReachedNext fails when next was not called, received a header in the AppSec namespace,
// or lost X-Custom.
func assertNoAppsecHeaderReachedNext(t *testing.T, received http.Header) {
	t.Helper()
	if received == nil {
		t.Fatal("next was not called")
	}
	for name, values := range received {
		if configuration.IsAppsecHeaderName(name) {
			t.Errorf("next received %s=%q", name, values)
		}
	}
	if got := received.Get("X-Custom"); got != "1" {
		t.Errorf("next X-Custom=%q want %q", got, "1")
	}
}

// TestServeHTTP_appsecRouterDropsClientAppsecHeaders proves a router with AppSec removes every client header in the
// AppSec namespace before the backend, whatever path lets the request through.
func TestServeHTTP_appsecRouterDropsClientAppsecHeaders(t *testing.T) {
	appsecOnly := Subscriptions{AppSec: true}
	t.Run("AppSec allow", func(t *testing.T) {
		b, received := newAppsecHeaderTestRouter(t, testBackoffRouterConfig(), appsecOnly)
		listener, client := startAppsecListenerForTest(t, http.StatusOK, `{"action":"allow"}`)
		bindTestAppSec(b, client)
		serveBackoffRequest(b, requestWithAppsecHeadersForTest())
		assertNoAppsecHeaderReachedNext(t, *received)
		for name, values := range listener.lastHeader() {
			if name == appsecTransactionHeaderForTest || name == "X-Crowdsec-Appsec-Foo" {
				t.Errorf("AppSec received client header %s=%q", name, values)
			}
		}
	})
	t.Run("bypassAppsec action rule", func(t *testing.T) {
		b, received := newAppsecHeaderTestRouter(t, testBackoffRouterConfig(), appsecOnly)
		listener, client := startAppsecListenerForTest(t, http.StatusOK, `{"action":"allow"}`)
		bindTestAppSec(b, client)
		b.actionRules = mustPathAction(t, "skip-appsec", "^/protected", httprule.ActionBypassAppsec)
		serveBackoffRequest(b, requestWithAppsecHeadersForTest())
		assertNoAppsecHeaderReachedNext(t, *received)
		if listener.lastHeader() != nil {
			t.Fatal("bypassAppsec must not call AppSec")
		}
	})
	t.Run("trusted client", func(t *testing.T) {
		cfg := testBackoffRouterConfig()
		cfg.BouncerClientTrustedIPs = []string{testBackoffClientIP}
		b, received := newAppsecHeaderTestRouter(t, cfg, appsecOnly)
		_, client := startAppsecListenerForTest(t, http.StatusOK, `{"action":"allow"}`)
		bindTestAppSec(b, client)
		serveBackoffRequest(b, requestWithAppsecHeadersForTest())
		assertNoAppsecHeaderReachedNext(t, *received)
	})
	t.Run("gate skip with passthrough", func(t *testing.T) {
		cfg := testBackoffRouterConfig()
		cfg.BouncerAppsecBackOffAction = configuration.FailureActionPassthrough
		b, received := newAppsecHeaderTestRouter(t, cfg, appsecOnly)
		client, _ := trippedAppSec(t)
		bindTestAppSec(b, client)
		serveBackoffRequest(b, requestWithAppsecHeadersForTest())
		assertNoAppsecHeaderReachedNext(t, *received)
	})
	t.Run("no published AppSec client with passthrough", func(t *testing.T) {
		cfg := testBackoffRouterConfig()
		cfg.BouncerAppsecFailureAction = configuration.FailureActionPassthrough
		b, received := newAppsecHeaderTestRouter(t, cfg, appsecOnly)
		serveBackoffRequest(b, requestWithAppsecHeadersForTest())
		assertNoAppsecHeaderReachedNext(t, *received)
	})
}

// TestServeHTTP_routerWithoutAppsecKeepsClientAppsecHeaders proves a router without AppSec, and a disabled bouncer,
// pass client headers in the AppSec namespace through.
func TestServeHTTP_routerWithoutAppsecKeepsClientAppsecHeaders(t *testing.T) {
	t.Run("router without AppSec", func(t *testing.T) {
		b, received := newAppsecHeaderTestRouter(t, testBackoffRouterConfig(), Subscriptions{})
		serveBackoffRequest(b, requestWithAppsecHeadersForTest())
		if got := received.Get("X-Crowdsec-Appsec-Foo"); got != "bar" {
			t.Fatalf("next X-Crowdsec-Appsec-Foo=%q want %q", got, "bar")
		}
	})
	t.Run("disabled bouncer", func(t *testing.T) {
		cfg := testBackoffRouterConfig()
		cfg.BouncerEnabled = false
		b, received := newAppsecHeaderTestRouter(t, cfg, Subscriptions{AppSec: true})
		serveBackoffRequest(b, requestWithAppsecHeadersForTest())
		if got := received.Get("X-Crowdsec-Appsec-Foo"); got != "bar" {
			t.Fatalf("next X-Crowdsec-Appsec-Foo=%q want %q", got, "bar")
		}
	})
}

// TestServeHTTP_traceIDReachesAppsecAsTransactionID proves the sanitized bouncerTraceHeadersCustomName value is the
// AppSec transaction id, and that an invalid, empty, or unconfigured trace header sends none.
func TestServeHTTP_traceIDReachesAppsecAsTransactionID(t *testing.T) {
	tests := []struct {
		name        string
		traceHeader string
		traceValue  string
		want        []string
	}{
		{name: "valid value forwarded", traceHeader: "X-Request-Id", traceValue: "req-42", want: []string{"req-42"}},
		{name: "invalid value dropped", traceHeader: "X-Request-Id", traceValue: "bad value<x>", want: nil},
		{name: "empty value dropped", traceHeader: "X-Request-Id", traceValue: "", want: nil},
		{name: "setting empty sends none", traceHeader: "", traceValue: "req-42", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testBackoffRouterConfig()
			cfg.BouncerTraceHeadersCustomName = tt.traceHeader
			b, received := newAppsecHeaderTestRouter(t, cfg, Subscriptions{AppSec: true})
			listener, client := startAppsecListenerForTest(t, http.StatusOK, `{"action":"allow"}`)
			bindTestAppSec(b, client)
			req := httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil)
			if tt.traceValue != "" {
				req.Header.Set("X-Request-Id", tt.traceValue)
			}
			req.Header.Set(appsecTransactionHeaderForTest, "client-chosen")
			serveBackoffRequest(b, req)
			if *received == nil {
				t.Fatal("next was not called")
			}
			got := listener.lastHeader().Values(appsecTransactionHeaderForTest)
			if len(got) != len(tt.want) || (len(got) == 1 && got[0] != tt.want[0]) {
				t.Fatalf("AppSec %s=%q want %q", appsecTransactionHeaderForTest, got, tt.want)
			}
		})
	}
}

// TestServeHTTP_appsecBanShowsTheTransactionID proves the ban page {{ .TraceID }} is the id the AppSec request carried.
func TestServeHTTP_appsecBanShowsTheTransactionID(t *testing.T) {
	cfg := testBackoffRouterConfig()
	cfg.BouncerTraceHeadersCustomName = "X-Request-Id"
	b, _ := newAppsecHeaderTestRouter(t, cfg, Subscriptions{AppSec: true})
	banTemplate, err := template.New("ban").Parse("id={{ .TraceID }}")
	if err != nil {
		t.Fatal(err)
	}
	b.banTemplate = banTemplate
	b.banTemplateContentType = "text/html; charset=utf-8"
	listener, client := startAppsecListenerForTest(t, http.StatusForbidden, `{"action":"ban","http_status":403}`)
	bindTestAppSec(b, client)
	req := httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil)
	req.Header.Set("X-Request-Id", "req-42")
	rw := serveBackoffRequest(b, req)
	if rw.Code != http.StatusForbidden || rw.Body.String() != "id=req-42" {
		t.Fatalf("status=%d body=%q want 403 id=req-42", rw.Code, rw.Body.String())
	}
	if got := listener.lastHeader().Get(appsecTransactionHeaderForTest); got != "req-42" {
		t.Fatalf("AppSec %s=%q want %q", appsecTransactionHeaderForTest, got, "req-42")
	}
}
