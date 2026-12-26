package bouncer

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"text/template"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionstore"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ip"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// testClientRequest is req plus the chosen client address for handler tests.
func testClientRequest(req *http.Request, remoteIP string) clientrequest.Request {
	parsed := net.ParseIP(remoteIP)
	if parsed != nil {
		remoteIP = parsed.String()
	}
	return clientrequest.New(req, remoteIP, parsed)
}

// continueAfterLAPIForTest is the ServeHTTP tail these tests enter directly: AppSec, then ModSec, then next.
func continueAfterLAPIForTest(b *Bouncer, rw http.ResponseWriter, req clientrequest.Request) {
	match := b.foldActionRules(req)
	if b.serveAppSec(rw, req, match) {
		return
	}
	if b.serveModSec(rw, req, match) {
		return
	}
	b.next.ServeHTTP(rw, req.Request)
}

func TestClientRequestRemoteIPIsCanonical(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	got := testClientRequest(req, "2001:0db8:0000:0000:0000:0000:0000:0001")
	if got.IPAddrString() != "2001:db8::1" {
		t.Fatalf("remoteIP=%q", got.IPAddrString())
	}
}

// TestServeHTTP_NonCanonicalHeaderHitsCanonicalIpBan fails if ServeHTTP keeps the raw
// header on remoteIP: lookup keys on that string and misses the canonical slot.
func TestServeHTTP_NonCanonicalHeaderHitsCanonicalIpBan(t *testing.T) {
	log := logger.New("ERROR")
	lapiClient, store := lapi.NewTestClient(log)
	store.Put(decisionstore.Decision{Scope: decisionscope.ScopeIP, Value: "2001:db8::1", Kind: decisionscope.BannedValue, DurationSec: 60})
	clientChecker, err := ip.NewChecker(log, nil)
	if err != nil {
		t.Fatal(err)
	}
	banTemplate, err := template.New("ban").Parse("banned")
	if err != nil {
		t.Fatal(err)
	}
	passed := false
	b := &Bouncer{
		enabled:                  true,
		forwardedHeadersInsecure: true,
		forwardedCustomHeader:    "X-Forwarded-For",
		trustedClients:           &ip.PoolStrategy{Checker: clientChecker},
		log:                      log,
		remediationStatusCode:    http.StatusForbidden,
		banTemplate:              banTemplate,
		banTemplateContentType:   "text/html; charset=utf-8",
		next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			passed = true
		}),
	}
	bindTestLAPI(b, lapiClient)
	req := httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil)
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("X-Forwarded-For", "2001:0db8:0000:0000:0000:0000:0000:0001")
	rw := httptest.NewRecorder()
	b.ServeHTTP(rw, req)
	if passed {
		t.Fatal("origin must not run; the expanded header must hit the canonical Ip ban")
	}
	if rw.Code != http.StatusForbidden {
		t.Fatalf("status=%d", rw.Code)
	}
}

func TestServeHTTP_PackedMemoryBanRecordsCrowdsecOrigin(t *testing.T) {
	log := logger.New("ERROR")
	lapiClient, store := lapi.NewTestClient(log)
	lapi.AttachTestMetricsReporter(lapiClient)
	lapi.SeedLiveSnapshotForTest(store, "203.0.113.10", decisionscope.BannedValue, "crowdsec", 60)
	clientChecker, err := ip.NewChecker(log, nil)
	if err != nil {
		t.Fatal(err)
	}
	banTemplate, err := template.New("ban").Parse("banned")
	if err != nil {
		t.Fatal(err)
	}
	passed := false
	b := &Bouncer{
		enabled:                true,
		trustedClients:         &ip.PoolStrategy{Checker: clientChecker},
		log:                    log,
		remediationStatusCode:  http.StatusForbidden,
		banTemplate:            banTemplate,
		banTemplateContentType: "text/html; charset=utf-8",
		next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			passed = true
		}),
	}
	bindTestLAPI(b, lapiClient)
	req := httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil)
	req.RemoteAddr = "203.0.113.10:1"
	rw := httptest.NewRecorder()
	b.ServeHTTP(rw, req)
	if passed {
		t.Fatal("origin must not run; packed ban must drop")
	}
	if rw.Code != http.StatusForbidden {
		t.Fatalf("status=%d", rw.Code)
	}
	if got := lapiClient.TestDroppedCount("crowdsec", "ipv4", "ban"); got != 1 {
		t.Fatalf("dropped crowdsec=%d", got)
	}
	wantBytes := clientrequest.New(req, "203.0.113.10", net.ParseIP("203.0.113.10")).EstimatedSize()
	if got := lapiClient.TestDroppedByteCount("crowdsec", "ipv4"); got != wantBytes {
		t.Fatalf("dropped bytes=%d want %d", got, wantBytes)
	}
}

func TestHandleBanServeHTTPWithDifferentMethods(t *testing.T) {
	html := "<html>You are banned</html>"
	banTemplate, _ := template.New("html").Delims("{{", "}}").Parse(html)
	tests := []struct {
		name              string
		method            string
		banTemplate       *template.Template
		expectBodyContent bool
	}{
		{name: "GET request should have body with template", method: http.MethodGet, banTemplate: banTemplate, expectBodyContent: true},
		{name: "HEAD request should NOT have body even with template", method: http.MethodHead, banTemplate: banTemplate, expectBodyContent: false},
		{name: "POST request should have body with template", method: http.MethodPost, banTemplate: banTemplate, expectBodyContent: true},
		{name: "PUT request should have body with template", method: http.MethodPut, banTemplate: banTemplate, expectBodyContent: true},
		{name: "DELETE request should have body with template", method: http.MethodDelete, banTemplate: banTemplate, expectBodyContent: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &Bouncer{
				remediationStatusCode:   http.StatusForbidden,
				remediationCustomHeader: "X-Test-Remediation",
				banTemplate:             tt.banTemplate,
				banTemplateContentType:  "text/html; charset=utf-8",
			}
			rw := httptest.NewRecorder()
			req := &http.Request{Method: tt.method}
			b.handleBanServeHTTP(rw, testClientRequest(req, "0.0.0.0"), "TEST", headerReasonLAPI, "")
			if rw.Code != http.StatusForbidden {
				t.Errorf("Expected status code 403, got %d", rw.Code)
			}
			if headerValue := rw.Header().Get("X-Test-Remediation"); headerValue != "a=ban,r=lapi" {
				t.Errorf("Expected header X-Test-Remediation to be 'a=ban,r=lapi', got %s", headerValue)
			}
			if got := rw.Header().Get("Cache-Control"); got != "no-cache, no-store" {
				t.Errorf("Expected Cache-Control no-cache, no-store, got %q", got)
			}
			body := rw.Body.String()
			hasBodyContent := len(body) > 0
			if hasBodyContent != tt.expectBodyContent {
				t.Errorf("Method %s: expected body content: %v, got body content: %v (body: %q)",
					tt.method, tt.expectBodyContent, hasBodyContent, body)
			}
			if tt.expectBodyContent && body != html {
				t.Errorf("Expected body %q, got %q", html, body)
			}
		})
	}
}

// TestHandleBanServeHTTPTrustedTraceID checks that only a conservative inbound TraceID token reaches the ban template.
func TestHandleBanServeHTTPTrustedTraceID(t *testing.T) {
	banTemplate, err := template.New("html").Parse("id={{ .TraceID }}")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name        string
		headerValue string
		wantBody    string
	}{
		{name: "UUID", headerValue: "550e8400-e29b-41d4-a716-446655440000", wantBody: "id=550e8400-e29b-41d4-a716-446655440000"},
		{name: "W3C traceparent", headerValue: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01", wantBody: "id=00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"},
		{name: "injection", headerValue: `";alert(1);//`, wantBody: "id="},
		{name: "201-character token", headerValue: strings.Repeat("a", 201), wantBody: "id="},
		{name: "empty header", headerValue: "", wantBody: "id="},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &Bouncer{
				remediationStatusCode:  http.StatusForbidden,
				banTemplate:            banTemplate,
				banTemplateContentType: "text/html; charset=utf-8",
				traceCustomHeader:      "X-Request-Id",
			}
			rw := httptest.NewRecorder()
			req := &http.Request{Method: http.MethodGet, Header: make(http.Header)}
			if tt.headerValue != "" {
				req.Header.Set("X-Request-Id", tt.headerValue)
			}
			b.handleBanServeHTTP(rw, testClientRequest(req, "0.0.0.0"), "TEST", headerReasonLAPI, "")
			body := rw.Body.String()
			if body != tt.wantBody {
				t.Errorf("body=%q want %q", body, tt.wantBody)
			}
		})
	}
}

func TestHandleBanServeHTTPContentType(t *testing.T) {
	html := "<html>You are banned</html>"
	banTemplate, _ := template.New("html").Delims("{{", "}}").Parse(html)
	tests := []struct {
		name                   string
		banTemplate            *template.Template
		banTemplateContentType string
	}{
		{name: "Default HTML content type", banTemplate: banTemplate, banTemplateContentType: "text/html; charset=utf-8"},
		{name: "Custom JSON content type", banTemplate: banTemplate, banTemplateContentType: "application/json"},
		{name: "Content type set even when banTemplate is nil", banTemplate: nil, banTemplateContentType: "application/json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &Bouncer{
				remediationStatusCode:  http.StatusForbidden,
				banTemplate:            tt.banTemplate,
				banTemplateContentType: tt.banTemplateContentType,
			}
			rw := httptest.NewRecorder()
			req := &http.Request{Method: http.MethodGet}
			b.handleBanServeHTTP(rw, testClientRequest(req, "0.0.0.0"), "TEST", headerReasonLAPI, "")
			if got := rw.Header().Get("Content-Type"); got != tt.banTemplateContentType {
				t.Errorf("Expected Content-Type %q, got %q", tt.banTemplateContentType, got)
			}
			if got := rw.Header().Get("Cache-Control"); got != "no-cache, no-store" {
				t.Errorf("Expected Cache-Control no-cache, no-store, got %q", got)
			}
		})
	}
}

func testBouncerWithAppsec(t *testing.T, handler http.HandlerFunc, banTemplate *template.Template) (*Bouncer, *httptest.Server) {
	t.Helper()
	appsecServer := connectiontest.NewServer(handler)
	appsecURL, err := url.Parse(appsecServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	b := &Bouncer{
		next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("next handler should not be called")
		}),
		remediationStatusCode:   http.StatusForbidden,
		remediationCustomHeader: "X-Remediation",
		banTemplate:             banTemplate,
		banTemplateContentType:  "text/html; charset=utf-8",
		log:                     logger.New("DEBUG"),
	}
	bindTestAppSec(b, appsec.NewTestClient(appsecURL, appsecServer.Client(), logger.New("DEBUG")))
	return b, appsecServer
}

func TestHandleNextServeHTTPRelaysStructuredAppsecChallenge(t *testing.T) {
	b, appsecServer := testBouncerWithAppsec(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{
			"action":"challenge",
			"http_status":200,
			"user_body_content":"<html>challenge</html>",
			"user_cookies":["__crowdsec_challenge=value; Path=/; HttpOnly"],
			"user_headers":{
				"Content-Type":["text/html"],
				"Cache-Control":["no-store"]
			}
		}`))
	}, nil)
	defer appsecServer.Close()

	recorder := httptest.NewRecorder()
	continueAfterLAPIForTest(b, recorder, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil), "192.0.2.10"))

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected challenge status 200, got %d", recorder.Code)
	}
	if got := recorder.Body.String(); got != "<html>challenge</html>" {
		t.Fatalf("expected appsec challenge body, got %q", got)
	}
	if got := recorder.Header().Get("Content-Type"); got != "text/html" {
		t.Fatalf("expected Content-Type relayed, got %q", got)
	}
	if got := recorder.Header().Get("Set-Cookie"); got != "__crowdsec_challenge=value; Path=/; HttpOnly" {
		t.Fatalf("expected Set-Cookie relayed, got %q", got)
	}
	if got := recorder.Header().Get("X-Remediation"); got != "a=captcha,r=challenge" {
		t.Fatalf("expected custom remediation header a=captcha,r=challenge, got %q", got)
	}
}

// testChallengeDropped relays one AppSec challenge envelope on path and returns origin appsec dropped requests and bytes.
func testChallengeDropped(t *testing.T, method, path string) (requests, bytes int64) {
	t.Helper()
	b, appsecServer := testBouncerWithAppsec(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"action":"challenge","http_status":200,"user_body_content":"<html>challenge</html>"}`))
	}, nil)
	t.Cleanup(appsecServer.Close)
	lapiClient, _ := lapi.NewTestClient(logger.New("ERROR"))
	lapi.AttachTestMetricsReporter(lapiClient)
	bindTestLAPI(b, lapiClient)
	rw := httptest.NewRecorder()
	continueAfterLAPIForTest(b, rw, testClientRequest(httptest.NewRequest(method, "http://example.com"+path, nil), "192.0.2.10"))
	return lapiClient.TestDroppedCount("appsec", "ipv4", ""), lapiClient.TestDroppedByteCount("appsec", "ipv4")
}

// TestHandleNextServeHTTPChallengePageIncrementsDroppedOnce counts the challenge page once (requests and bytes) and skips /crowdsec-internal/challenge/submit.
func TestHandleNextServeHTTPChallengePageIncrementsDroppedOnce(t *testing.T) {
	if requests, bytes := testChallengeDropped(t, http.MethodGet, "/protected"); requests != 1 || bytes <= 0 {
		t.Fatalf("protected dropped requests=%d bytes=%d, want 1 and > 0", requests, bytes)
	}
	if requests, bytes := testChallengeDropped(t, http.MethodPost, "/crowdsec-internal/challenge/submit"); requests != 0 || bytes != 0 {
		t.Fatalf("submit dropped requests=%d bytes=%d, want 0 and 0", requests, bytes)
	}
}

// TestHandleNextServeHTTPChallengeCSPReplacesAndCookiesStaySeparate proves
// https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/397:
// AppSec user_headers of the same name replace (including CSP), and each user_cookies value is its own Set-Cookie.
func TestHandleNextServeHTTPChallengeCSPReplacesAndCookiesStaySeparate(t *testing.T) {
	b, appsecServer := testBouncerWithAppsec(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{
			"action":"challenge",
			"http_status":200,
			"user_body_content":"<html>challenge</html>",
			"user_cookies":["first=one; Path=/","second=two; Path=/"],
			"user_headers":{
				"Content-Security-Policy":["script-src 'none'"]
			}
		}`))
	}, nil)
	defer appsecServer.Close()

	// Pre-set CSP so replace (not append) is observable on the same writer map.
	recorder := httptest.NewRecorder()
	recorder.Header().Set("Content-Security-Policy", "default-src 'self'")
	continueAfterLAPIForTest(b, recorder, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil), "192.0.2.10"))

	csp := recorder.Header().Values("Content-Security-Policy")
	if len(csp) != 1 || csp[0] != "script-src 'none'" {
		t.Fatalf("expected one AppSec CSP, got %q", csp)
	}
	cookies := recorder.Header().Values("Set-Cookie")
	if len(cookies) != 2 {
		t.Fatalf("expected two Set-Cookie values, got %q", cookies)
	}
	if cookies[0] != "first=one; Path=/" || cookies[1] != "second=two; Path=/" {
		t.Fatalf("expected each user_cookies value as its own Set-Cookie, got %q", cookies)
	}
}

func TestHandleNextServeHTTPLegacyAppsecForbiddenFallsBackToBan(t *testing.T) {
	b, appsecServer := testBouncerWithAppsec(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}, nil)
	defer appsecServer.Close()

	recorder := httptest.NewRecorder()
	continueAfterLAPIForTest(b, recorder, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil), "192.0.2.10"))

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected fallback ban status 403, got %d", recorder.Code)
	}
	if got := recorder.Header().Get("X-Remediation"); got != "a=ban,r=appsec-failure" {
		t.Fatalf("expected fallback remediation header a=ban,r=appsec-failure, got %q", got)
	}
}

func TestHandleNextServeHTTPStructuredBanKeepsBanTemplate(t *testing.T) {
	banTemplate, err := template.New("ban").Parse("<html>custom ban for {{.ClientIP}} reason={{.RemediationReason}}</html>")
	if err != nil {
		t.Fatal(err)
	}
	b, appsecServer := testBouncerWithAppsec(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"action":"ban","http_status":403,"user_body_content":"appsec default page"}`))
	}, banTemplate)
	defer appsecServer.Close()

	recorder := httptest.NewRecorder()
	continueAfterLAPIForTest(b, recorder, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil), "192.0.2.10"))

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", recorder.Code)
	}
	want := "<html>custom ban for 192.0.2.10 reason=APPSEC</html>"
	if got := recorder.Body.String(); got != want {
		t.Fatalf("appsec ban must keep the configured ban template, got %q want %q", got, want)
	}
	if got := recorder.Header().Get("X-Remediation"); got != "a=ban,r=appsec" {
		t.Fatalf("expected remediation header a=ban,r=appsec, got %q", got)
	}
}

// TestHandleNextServeHTTPAppsecBanStatus proves an AppSec ban reaches the client with its http_status.
// Upstream https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/421: the listener
// answers 403 with {"action":"ban","http_status":429} for RateLimit(). Upstream
// https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/436 relays any http_status from
// 200 to 599 (SetReturnCode(), user_blocked_http_code). Zero, missing, or out-of-range values keep
// remediationStatusCode.
func TestHandleNextServeHTTPAppsecBanStatus(t *testing.T) {
	tests := []struct {
		name                  string
		envelope              string
		method                string
		remediationStatusCode int
		wantStatus            int
		wantBody              string
	}{
		{name: "rate limit", envelope: `{"action":"ban","http_status":429}`, method: http.MethodGet, remediationStatusCode: http.StatusForbidden, wantStatus: http.StatusTooManyRequests, wantBody: "<html>ban 192.0.2.10</html>"},
		{name: "rate limit wins over configured status", envelope: `{"action":"ban","http_status":429}`, method: http.MethodGet, remediationStatusCode: http.StatusServiceUnavailable, wantStatus: http.StatusTooManyRequests, wantBody: "<html>ban 192.0.2.10</html>"},
		{name: "rate limit HEAD has no body", envelope: `{"action":"ban","http_status":429}`, method: http.MethodHead, remediationStatusCode: http.StatusForbidden, wantStatus: http.StatusTooManyRequests, wantBody: ""},
		{name: "plain ban", envelope: `{"action":"ban","http_status":403}`, method: http.MethodGet, remediationStatusCode: http.StatusForbidden, wantStatus: http.StatusForbidden, wantBody: "<html>ban 192.0.2.10</html>"},
		{name: "default 403 wins over configured status", envelope: `{"action":"ban","http_status":403}`, method: http.MethodGet, remediationStatusCode: http.StatusServiceUnavailable, wantStatus: http.StatusForbidden, wantBody: "<html>ban 192.0.2.10</html>"},
		{name: "custom user code", envelope: `{"action":"ban","http_status":418}`, method: http.MethodGet, remediationStatusCode: http.StatusForbidden, wantStatus: http.StatusTeapot, wantBody: "<html>ban 192.0.2.10</html>"},
		{name: "lowest relayed code", envelope: `{"action":"ban","http_status":200}`, method: http.MethodGet, remediationStatusCode: http.StatusForbidden, wantStatus: http.StatusOK, wantBody: "<html>ban 192.0.2.10</html>"},
		{name: "highest relayed code", envelope: `{"action":"ban","http_status":599}`, method: http.MethodGet, remediationStatusCode: http.StatusForbidden, wantStatus: 599, wantBody: "<html>ban 192.0.2.10</html>"},
		{name: "no content code has no body", envelope: `{"action":"ban","http_status":204}`, method: http.MethodGet, remediationStatusCode: http.StatusForbidden, wantStatus: http.StatusNoContent, wantBody: ""},
		{name: "invalid user code", envelope: `{"action":"ban","http_status":99}`, method: http.MethodGet, remediationStatusCode: http.StatusForbidden, wantStatus: http.StatusForbidden, wantBody: "<html>ban 192.0.2.10</html>"},
		{name: "informational code", envelope: `{"action":"ban","http_status":199}`, method: http.MethodGet, remediationStatusCode: http.StatusServiceUnavailable, wantStatus: http.StatusServiceUnavailable, wantBody: "<html>ban 192.0.2.10</html>"},
		{name: "code above range", envelope: `{"action":"ban","http_status":600}`, method: http.MethodGet, remediationStatusCode: http.StatusServiceUnavailable, wantStatus: http.StatusServiceUnavailable, wantBody: "<html>ban 192.0.2.10</html>"},
		{name: "missing http_status", envelope: `{"action":"ban"}`, method: http.MethodGet, remediationStatusCode: http.StatusServiceUnavailable, wantStatus: http.StatusServiceUnavailable, wantBody: "<html>ban 192.0.2.10</html>"},
	}
	banTemplate, err := template.New("ban").Parse("<html>ban {{.ClientIP}}</html>")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, appsecServer := testBouncerWithAppsec(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(tt.envelope))
			}, banTemplate)
			defer appsecServer.Close()
			b.remediationStatusCode = tt.remediationStatusCode

			recorder := httptest.NewRecorder()
			continueAfterLAPIForTest(b, recorder, testClientRequest(httptest.NewRequest(tt.method, "http://example.com/login", nil), "192.0.2.10"))

			if recorder.Code != tt.wantStatus {
				t.Fatalf("expected status %d, got %d", tt.wantStatus, recorder.Code)
			}
			if got := recorder.Body.String(); got != tt.wantBody {
				t.Fatalf("expected the operator ban page %q, got %q", tt.wantBody, got)
			}
			if got := recorder.Header().Get("X-Remediation"); got != "a=ban,r=appsec" {
				t.Fatalf("expected remediation header a=ban,r=appsec, got %q", got)
			}
			if got := recorder.Header().Get("Cache-Control"); got != "no-cache, no-store" {
				t.Fatalf("expected the ban Cache-Control, got %q", got)
			}
			if got := recorder.Header().Values("Retry-After"); len(got) != 0 {
				t.Fatalf("expected no Retry-After on an AppSec ban (AppSec sends no end time), got %q", got)
			}
		})
	}
}

func TestHandleNextServeHTTPChallengeFallsBackToBanContentType(t *testing.T) {
	b, appsecServer := testBouncerWithAppsec(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"action":"challenge","http_status":200,"user_body_content":"<html>challenge</html>"}`))
	}, nil)
	defer appsecServer.Close()

	recorder := httptest.NewRecorder()
	continueAfterLAPIForTest(b, recorder, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil), "192.0.2.10"))

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected challenge status 200, got %d", recorder.Code)
	}
	if got := recorder.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Fatalf("challenge without a Content-Type from appsec should fall back, got %q", got)
	}
}

func TestHandleNextServeHTTPOutOfRangeStatusDoesNotPanic(t *testing.T) {
	b, appsecServer := testBouncerWithAppsec(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"action":"challenge","http_status":42,"user_body_content":"<html>challenge</html>"}`))
	}, nil)
	defer appsecServer.Close()

	recorder := httptest.NewRecorder()
	continueAfterLAPIForTest(b, recorder, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil), "192.0.2.10"))

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected clamped status 403, got %d", recorder.Code)
	}
}

// TestHandleNextServeHTTPEmptyChallengeBodyBansWithBanPage proves
// https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/397:
// missing or empty-string challenge user_body_content fail-closes to the operator ban page.
func TestHandleNextServeHTTPEmptyChallengeBodyBansWithBanPage(t *testing.T) {
	banTemplate, err := template.New("ban").Parse("<html>operator ban for {{.ClientIP}}</html>")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		body string
	}{
		{name: "missing", body: `{"action":"challenge","http_status":200}`},
		{name: "empty-string", body: `{"action":"challenge","http_status":200,"user_body_content":""}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, appsecServer := testBouncerWithAppsec(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(tc.body))
			}, banTemplate)
			defer appsecServer.Close()

			recorder := httptest.NewRecorder()
			continueAfterLAPIForTest(b, recorder, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil), "192.0.2.10"))

			if recorder.Code != http.StatusForbidden {
				t.Fatalf("expected ban status 403, got %d", recorder.Code)
			}
			if got := recorder.Header().Get("X-Remediation"); got != "a=ban,r=appsec-challenge-empty" {
				t.Fatalf("expected a=ban,r=appsec-challenge-empty header, got %q", got)
			}
			want := "<html>operator ban for 192.0.2.10</html>"
			if got := recorder.Body.String(); got != want {
				t.Fatalf("expected operator ban page, got %q", got)
			}
		})
	}
}

func TestHandleNextServeHTTPZeroStatusIs200(t *testing.T) {
	b, appsecServer := testBouncerWithAppsec(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"action":"challenge","user_body_content":"<html>challenge</html>"}`))
	}, nil)
	defer appsecServer.Close()

	recorder := httptest.NewRecorder()
	continueAfterLAPIForTest(b, recorder, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil), "192.0.2.10"))

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected missing http_status to be 200, got %d", recorder.Code)
	}
}

func TestHandleNextServeHTTPAllowCallsNext(t *testing.T) {
	appsecServer := connectiontest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"action":"allow"}`))
	}))
	defer appsecServer.Close()
	appsecURL, err := url.Parse(appsecServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	nextCalled := false
	b := &Bouncer{
		next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			nextCalled = true
		}),
		log: logger.New("ERROR"),
	}
	bindTestAppSec(b, appsec.NewTestClient(appsecURL, appsecServer.Client(), logger.New("ERROR")))
	continueAfterLAPIForTest(b, httptest.NewRecorder(), testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil), "192.0.2.10"))
	if !nextCalled {
		t.Fatal("next handler should be called for allow")
	}
}

// TestHandleNextServeHTTPAllowKeepsChallengePathsFromOrigin proves AppSec allow
// (and unpublished passthrough) on /crowdsec-internal/challenge/ is 404, not origin.
func TestHandleNextServeHTTPAllowKeepsChallengePathsFromOrigin(t *testing.T) {
	appsecServer := connectiontest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"action":"allow"}`))
	}))
	t.Cleanup(appsecServer.Close)
	appsecURL, err := url.Parse(appsecServer.URL)
	if err != nil {
		t.Fatal(err)
	}

	newAllowBouncer := func() (*Bouncer, *bool) {
		nextCalled := false
		b := &Bouncer{
			next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				nextCalled = true
			}),
			log: logger.New("ERROR"),
		}
		bindTestAppSec(b, appsec.NewTestClient(appsecURL, appsecServer.Client(), logger.New("ERROR")))
		return b, &nextCalled
	}

	t.Run("custom.js", func(t *testing.T) {
		b, nextCalled := newAllowBouncer()
		rw := httptest.NewRecorder()
		continueAfterLAPIForTest(b, rw, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/crowdsec-internal/challenge/custom.js", nil), "192.0.2.10"))
		if *nextCalled {
			t.Fatal("next must not run for an unanswered challenge path")
		}
		if rw.Code != http.StatusNotFound {
			t.Fatalf("status=%d want 404", rw.Code)
		}
	})
	t.Run("protected", func(t *testing.T) {
		b, nextCalled := newAllowBouncer()
		continueAfterLAPIForTest(b, httptest.NewRecorder(), testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil), "192.0.2.10"))
		if !*nextCalled {
			t.Fatal("next handler should be called for allow outside the challenge prefix")
		}
	})
	t.Run("unpublished passthrough custom.js", func(t *testing.T) {
		nextCalled := false
		b := &Bouncer{
			appsecLeg:           legBinding{subscribed: true},
			appsecFailureAction: configuration.FailureActionPassthrough,
			log:                 logger.New("ERROR"),
			next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				nextCalled = true
			}),
		}
		rw := httptest.NewRecorder()
		continueAfterLAPIForTest(b, rw, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/crowdsec-internal/challenge/custom.js", nil), "192.0.2.10"))
		if nextCalled {
			t.Fatal("next must not run for unpublished AppSec passthrough on a challenge path")
		}
		if rw.Code != http.StatusNotFound {
			t.Fatalf("status=%d want 404", rw.Code)
		}
	})
	// A bypassAppsec rule does not skip AppSec on the challenge prefix, so the 404 guard still applies.
	t.Run("appsec bypass rule custom.js", func(t *testing.T) {
		b, nextCalled := newAllowBouncer()
		b.actionRules = mustPathAction(t, "appsec", "^/crowdsec-internal/challenge/", httprule.ActionBypassAppsec)
		rw := httptest.NewRecorder()
		continueAfterLAPIForTest(b, rw, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/crowdsec-internal/challenge/custom.js", nil), "192.0.2.10"))
		if *nextCalled || rw.Code != http.StatusNotFound {
			t.Fatalf("next=%v status=%d, want 404 and no next: a bypass rule must not skip AppSec on the challenge prefix", *nextCalled, rw.Code)
		}
	})
	t.Run("appsec not subscribed custom.js", func(t *testing.T) {
		nextCalled := false
		b := &Bouncer{
			log: logger.New("ERROR"),
			next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				nextCalled = true
			}),
		}
		rw := httptest.NewRecorder()
		continueAfterLAPIForTest(b, rw, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/crowdsec-internal/challenge/custom.js", nil), "192.0.2.10"))
		if !nextCalled || rw.Code == http.StatusNotFound {
			t.Fatalf("next=%v status=%d, want next called and no 404 without AppSec", nextCalled, rw.Code)
		}
	})
}

// failingBodyForDisconnectTest simulates a readable POST whose Read fails mid-copy.
type failingBodyForDisconnectTest struct {
	err error
}

func (b failingBodyForDisconnectTest) Read(_ []byte) (int, error) {
	return 0, b.err
}

func (failingBodyForDisconnectTest) Close() error { return nil }

type statusWatchRecorder struct {
	*httptest.ResponseRecorder
	wroteStatus bool
}

func (r *statusWatchRecorder) WriteHeader(code int) {
	r.wroteStatus = true
	r.ResponseRecorder.WriteHeader(code)
}

// TestHandleNextServeHTTP_clientDisconnected is a regression for
// https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/395
func TestHandleNextServeHTTP_clientDisconnected(t *testing.T) {
	var appsecHits int
	appsecServer := connectiontest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		appsecHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer appsecServer.Close()
	appsecURL, err := url.Parse(appsecServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	traceLog := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: logger.LevelTrace}))
	lapiClient, _ := lapi.NewTestClient(logger.New("ERROR"))
	lapi.AttachTestMetricsReporter(lapiClient)
	nextCalled := false
	b := &Bouncer{
		next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			nextCalled = true
		}),
		appsecFailureAction:     configuration.FailureActionBan,
		remediationStatusCode:   http.StatusForbidden,
		remediationCustomHeader: "X-Remediation",
		log:                     traceLog,
	}
	bindTestLAPI(b, lapiClient)
	bindTestAppSec(b, appsec.NewTestClient(appsecURL, appsecServer.Client(), logger.New("ERROR")))
	req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", failingBodyForDisconnectTest{err: context.Canceled})
	req.ContentLength = 100
	rw := &statusWatchRecorder{ResponseRecorder: httptest.NewRecorder()}
	continueAfterLAPIForTest(b, rw, testClientRequest(req, "192.0.2.10"))
	if nextCalled {
		t.Fatal("origin must not run after client disconnect")
	}
	if appsecHits != 0 {
		t.Fatalf("AppSec called %d times, want 0", appsecHits)
	}
	if rw.wroteStatus {
		t.Fatalf("must not WriteHeader; got status %d", rw.Code)
	}
	if got := rw.Header().Get("X-Remediation"); got != "a=error,r=client-disconnected" {
		t.Fatalf("header=%q want %q", got, "a=error,r=client-disconnected")
	}
	if got := lapiClient.TestDroppedCount(lapi.OriginPluginAppsecFailure, "ipv4", "ban"); got != 0 {
		t.Fatalf("dropped ban count=%d want 0", got)
	}
	logged := logBuf.String()
	if !strings.Contains(logged, "client disconnected while buffering the request body") {
		t.Fatalf("TRACE log missing disconnect line: %s", logged)
	}

	t.Run("INFO logger stays silent", func(t *testing.T) {
		var infoBuf bytes.Buffer
		infoLog := slog.New(slog.NewJSONHandler(&infoBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
		b.log = infoLog
		req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", failingBodyForDisconnectTest{err: context.Canceled})
		req.ContentLength = 100
		continueAfterLAPIForTest(b, httptest.NewRecorder(), testClientRequest(req, "192.0.2.10"))
		if infoBuf.Len() != 0 {
			t.Fatalf("INFO log should be empty, got %s", infoBuf.String())
		}
	})
}

// newBodyReadTestBouncer is a bouncer with AppSec and LAPI metrics whose origin and AppSec hits are counted.
func newBodyReadTestBouncer(t *testing.T, failureAction string) (*Bouncer, *lapi.Client, *bool, *int) {
	t.Helper()
	appsecHits := new(int)
	appsecServer := connectiontest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		*appsecHits++
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(appsecServer.Close)
	appsecURL, err := url.Parse(appsecServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	lapiClient, _ := lapi.NewTestClient(logger.New("ERROR"))
	lapi.AttachTestMetricsReporter(lapiClient)
	nextCalled := new(bool)
	b := &Bouncer{
		next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			*nextCalled = true
		}),
		appsecFailureAction:     failureAction,
		remediationStatusCode:   http.StatusForbidden,
		remediationCustomHeader: "X-Remediation",
		log:                     logger.New("ERROR"),
	}
	bindTestLAPI(b, lapiClient)
	bindTestAppSec(b, appsec.NewTestClient(appsecURL, appsecServer.Client(), logger.New("ERROR")))
	return b, lapiClient, nextCalled, appsecHits
}

// TestHandleNextServeHTTP_clientBodyRead covers upstream PR #401: a client body that cannot be read
// whole while the client is still connected is answered 400, never a ban, whatever the failure action.
func TestHandleNextServeHTTP_clientBodyRead(t *testing.T) {
	for _, failureAction := range []string{configuration.FailureActionBan, configuration.FailureActionPassthrough, configuration.FailureActionCaptcha} {
		t.Run(failureAction, func(t *testing.T) {
			b, lapiClient, nextCalled, appsecHits := newBodyReadTestBouncer(t, failureAction)
			req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", failingBodyForDisconnectTest{err: errors.New("i/o timeout")})
			req.ContentLength = 100
			rw := httptest.NewRecorder()
			continueAfterLAPIForTest(b, rw, testClientRequest(req, "192.0.2.10"))
			if *nextCalled {
				t.Fatal("origin must not run when the client body could not be read")
			}
			if *appsecHits != 0 {
				t.Fatalf("AppSec called %d times, want 0", *appsecHits)
			}
			if rw.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want %d", rw.Code, http.StatusBadRequest)
			}
			if got := rw.Header().Get("X-Remediation"); got != "a=error,r=client-body-read" {
				t.Fatalf("header=%q want %q", got, "a=error,r=client-body-read")
			}
			if got := lapiClient.TestDroppedCount(lapi.OriginPluginAppsecFailure, "ipv4", "ban"); got != 0 {
				t.Fatalf("dropped ban count=%d want 0", got)
			}
			if got := lapiClient.TestDroppedCount(lapi.OriginPluginAppsecFailure, "ipv4", "captcha"); got != 0 {
				t.Fatalf("dropped captcha count=%d want 0", got)
			}
		})
	}
}

// TestHandleNextServeHTTP_canceledContextReadErrIsDisconnect covers an HTTP/2 stream reset: net/http
// cancels the request context and the body read fails with an error that does not wrap context.Canceled.
func TestHandleNextServeHTTP_canceledContextReadErrIsDisconnect(t *testing.T) {
	b, lapiClient, nextCalled, appsecHits := newBodyReadTestBouncer(t, configuration.FailureActionBan)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", failingBodyForDisconnectTest{err: errors.New("stream error: stream ID 1; CANCEL")}).WithContext(ctx)
	req.ContentLength = 100
	rw := &statusWatchRecorder{ResponseRecorder: httptest.NewRecorder()}
	continueAfterLAPIForTest(b, rw, testClientRequest(req, "192.0.2.10"))
	if *nextCalled || *appsecHits != 0 {
		t.Fatalf("next=%v appsecHits=%d, want neither", *nextCalled, *appsecHits)
	}
	if rw.wroteStatus {
		t.Fatalf("must not WriteHeader; got status %d", rw.Code)
	}
	if got := rw.Header().Get("X-Remediation"); got != "a=error,r=client-disconnected" {
		t.Fatalf("header=%q want %q", got, "a=error,r=client-disconnected")
	}
	if got := lapiClient.TestDroppedCount(lapi.OriginPluginAppsecFailure, "ipv4", "ban"); got != 0 {
		t.Fatalf("dropped ban count=%d want 0", got)
	}
}

func TestTwoBouncersDistinctLapiFailureActions(t *testing.T) {
	shared := &lapi.Client{}
	passthroughCalled := false
	passthrough := &Bouncer{
		next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			passthroughCalled = true
		}),
		log:               logger.New("ERROR"),
		lapiFailureAction: configuration.FailureActionPassthrough,
	}
	bindTestLAPI(passthrough, shared)
	ban := &Bouncer{
		next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("ban bouncer must not call next")
		}),
		remediationStatusCode: http.StatusForbidden,
		log:                   logger.New("ERROR"),
		lapiFailureAction:     configuration.FailureActionBan,
	}
	bindTestLAPI(ban, shared)
	if !passthrough.SameLapiClient(ban) {
		t.Fatal("both bouncers must share one Client")
	}
	passReq := testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/", nil), "192.0.2.10")
	if passthrough.applyLapiFailureAction(httptest.NewRecorder(), passReq, httprule.ActionMatch{}, configuration.ReasonTECH, headerReasonStreamUnhealthy, lapi.OriginPluginTechStreamFail) {
		t.Fatal("passthrough must leave the request unfinished")
	}
	passthrough.next.ServeHTTP(httptest.NewRecorder(), passReq.Request)
	if !passthroughCalled {
		t.Fatal("passthrough bouncer must use the pass path")
	}
	recorder := httptest.NewRecorder()
	if !ban.applyLapiFailureAction(recorder, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/", nil), "192.0.2.10"), httprule.ActionMatch{}, configuration.ReasonLAPI, headerReasonLAPIFailure, lapi.OriginPluginLapiFailure) {
		t.Fatal("ban must finish the request")
	}
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("ban want 403, got %d", recorder.Code)
	}
}

func TestApplyLapiFailureAction(t *testing.T) {
	t.Run("passthrough calls next", func(t *testing.T) {
		nextCalled := false
		b := &Bouncer{
			next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				nextCalled = true
			}),
			log:               logger.New("ERROR"),
			lapiFailureAction: configuration.FailureActionPassthrough,
		}
		passReq := testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/", nil), "192.0.2.10")
		if b.applyLapiFailureAction(httptest.NewRecorder(), passReq, httprule.ActionMatch{}, configuration.ReasonTECH, headerReasonStreamUnhealthy, lapi.OriginPluginTechStreamFail) {
			t.Fatal("passthrough must leave the request unfinished")
		}
		b.next.ServeHTTP(httptest.NewRecorder(), passReq.Request)
		if !nextCalled {
			t.Fatal("passthrough should use the pass path")
		}
	})
	t.Run("ban forbids", func(t *testing.T) {
		b := &Bouncer{
			next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("next handler should not be called")
			}),
			remediationStatusCode: http.StatusForbidden,
			log:                   logger.New("ERROR"),
			lapiFailureAction:     configuration.FailureActionBan,
		}
		recorder := httptest.NewRecorder()
		if !b.applyLapiFailureAction(recorder, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/", nil), "192.0.2.10"), httprule.ActionMatch{}, configuration.ReasonLAPI, headerReasonLAPIFailure, lapi.OriginPluginLapiFailure) {
			t.Fatal("ban must finish the request")
		}
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("ban want 403, got %d", recorder.Code)
		}
	})
}

func TestHandleNextServeHTTPAppsecFailureAction(t *testing.T) {
	t.Run("500 passthrough calls next", func(t *testing.T) {
		appsecServer := connectiontest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer appsecServer.Close()
		appsecURL, err := url.Parse(appsecServer.URL)
		if err != nil {
			t.Fatal(err)
		}
		nextCalled := false
		b := &Bouncer{
			next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				nextCalled = true
			}),
			appsecFailureAction: configuration.FailureActionPassthrough,
			log:                 logger.New("ERROR"),
		}
		bindTestAppSec(b, appsec.NewTestClient(appsecURL, appsecServer.Client(), logger.New("ERROR")))
		continueAfterLAPIForTest(b, httptest.NewRecorder(), testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil), "192.0.2.10"))
		if !nextCalled {
			t.Fatal("passthrough on AppSec 500 should call next")
		}
	})
	t.Run("500 ban forbids", func(t *testing.T) {
		b, appsecServer := testBouncerWithAppsec(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}, nil)
		defer appsecServer.Close()
		b.appsecFailureAction = configuration.FailureActionBan
		recorder := httptest.NewRecorder()
		continueAfterLAPIForTest(b, recorder, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil), "192.0.2.10"))
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("ban on AppSec 500 want 403, got %d", recorder.Code)
		}
	})
}

func TestNewForwardedHeadersInsecureHeaderName(t *testing.T) {
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	log := logger.New("ERROR")
	t.Run("default custom name becomes X-Real-Ip", func(t *testing.T) {
		cfg := configuration.New()
		cfg.LapiMode = configuration.StreamMode
		cfg.BouncerForwardedHeadersInsecure = true
		b, err := New(next, "test", cfg, trustedIPCheckers(t, cfg), Subscriptions{AppSec: true}, log)
		if err != nil {
			t.Fatalf("New = %v", err)
		}
		if b.forwardedCustomHeader != "X-Real-Ip" {
			t.Fatalf("forwardedCustomHeader = %q want X-Real-Ip", b.forwardedCustomHeader)
		}
	})
	t.Run("explicit non-default name is passed through", func(t *testing.T) {
		cfg := configuration.New()
		cfg.LapiMode = configuration.StreamMode
		cfg.BouncerForwardedHeadersInsecure = true
		cfg.BouncerForwardedHeadersCustomName = "CF-Connecting-IP"
		b, err := New(next, "test", cfg, trustedIPCheckers(t, cfg), Subscriptions{AppSec: true}, log)
		if err != nil {
			t.Fatalf("New = %v", err)
		}
		if b.forwardedCustomHeader != "CF-Connecting-IP" {
			t.Fatalf("forwardedCustomHeader = %q want CF-Connecting-IP", b.forwardedCustomHeader)
		}
	})
}
