package bouncer

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// Responses the plugin writes itself that are neither a ban nor a captcha carry exactly
// Cache-Control: no-cache, no-store, like the ban page, the captcha page, and relayed WAF blocks.

// assertNoStore fails unless rw answered status with Cache-Control exactly no-cache, no-store.
func assertNoStore(t *testing.T, rw *httptest.ResponseRecorder, status int) {
	t.Helper()
	if rw.Code != status {
		t.Fatalf("status=%d want %d", rw.Code, status)
	}
	if got := rw.Header().Values("Cache-Control"); len(got) != 1 || got[0] != "no-cache, no-store" {
		t.Fatalf("Cache-Control=%q want exactly [\"no-cache, no-store\"]", got)
	}
}

// TestServeHTTP_unansweredChallengePath404IsNoStore proves the 404 on an AppSec challenge path
// nothing answered is not cacheable.
func TestServeHTTP_unansweredChallengePath404IsNoStore(t *testing.T) {
	b := &Bouncer{
		appsecLeg:           legBinding{subscribed: true},
		appsecFailureAction: configuration.FailureActionPassthrough,
		log:                 logger.New("ERROR"),
		next:                http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("origin must not run") }),
	}
	rw := httptest.NewRecorder()
	continueAfterLAPIForTest(b, rw, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/crowdsec-internal/challenge/custom.js", nil), "192.0.2.10"))
	assertNoStore(t, rw, http.StatusNotFound)
}

// TestServeHTTP_modsecBodyOverLimit413IsNoStore proves the 413 over modsecBodyLimit is not cacheable.
func TestServeHTTP_modsecBodyOverLimit413IsNoStore(t *testing.T) {
	b, passed := testModsecBouncer(t, configuration.FailureActionPassthrough, nil)
	bindTestModSec(b, blockingModsec(t))
	req := httptest.NewRequest(http.MethodPost, "http://example.com/", strings.NewReader("123456789"))
	req.RemoteAddr = "127.0.0.1:1"
	rw := httptest.NewRecorder()
	b.ServeHTTP(rw, req)
	if *passed {
		t.Fatal("a body over the limit must not reach origin")
	}
	assertNoStore(t, rw, http.StatusRequestEntityTooLarge)
}

// TestServeHTTP_bodyReadTimeout400IsNoStore proves the 400 a=error,r=body-read-timeout is not cacheable on each leg.
func TestServeHTTP_bodyReadTimeout400IsNoStore(t *testing.T) {
	for _, leg := range []string{legAppsec, legModsec} {
		t.Run(leg, func(t *testing.T) {
			var hits atomic.Int32
			b, _ := bodyReadTimeoutTestBouncer(t, leg, configuration.FailureActionPassthrough, nil, &hits)
			rw := httptest.NewRecorder()
			continueAfterLAPIForTest(b, rw, testClientRequest(stalledTestRequest(t), "203.0.113.40"))
			if got := testVerdict(rw.Header().Get("X-Remediation")); got != "a=error,r=body-read-timeout" {
				t.Fatalf("X-Remediation=%q want a=error,r=body-read-timeout", got)
			}
			assertNoStore(t, rw, http.StatusBadRequest)
		})
	}
}

// TestServeHTTP_clientBodyRead400IsNoStore proves the 400 a=error,r=client-body-read is not cacheable.
func TestServeHTTP_clientBodyRead400IsNoStore(t *testing.T) {
	b, _, nextCalled, _ := newBodyReadTestBouncer(t, configuration.FailureActionPassthrough)
	req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", failingBodyForDisconnectTest{err: errors.New("i/o timeout")})
	req.ContentLength = 100
	rw := httptest.NewRecorder()
	continueAfterLAPIForTest(b, rw, testClientRequest(req, "192.0.2.10"))
	if *nextCalled {
		t.Fatal("an unreadable body must not reach origin")
	}
	if got := testVerdict(rw.Header().Get("X-Remediation")); got != "a=error,r=client-body-read" {
		t.Fatalf("X-Remediation=%q want a=error,r=client-body-read", got)
	}
	assertNoStore(t, rw, http.StatusBadRequest)
}
