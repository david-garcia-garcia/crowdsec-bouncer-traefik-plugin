package bouncer

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"text/template"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionstore"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ip"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// TestServeHTTP_LAPIBanAnswered429HasNoRetryAfter proves a LAPI ban answered 429 sends no Retry-After, even
// though the stored decision has a known duration: a decision's time left is not a retry time
// (core_plugin_middleware_bouncer, "Bans carry no Retry-After").
func TestServeHTTP_LAPIBanAnswered429HasNoRetryAfter(t *testing.T) {
	log := logger.New("ERROR")
	lapiClient, store := lapi.NewTestClient(log)
	store.Put(decisionstore.Decision{Scope: decisionscope.ScopeIP, Value: "192.0.2.44", Kind: decisionscope.BannedValue, DurationSec: 3600})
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
		remediationStatusCode:    http.StatusTooManyRequests,
		banTemplate:              banTemplate,
		banTemplateContentType:   "text/html; charset=utf-8",
		next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			passed = true
		}),
	}
	bindTestLAPI(b, lapiClient)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := httptest.NewRequest(method, "http://example.com/protected", nil)
		req.RemoteAddr = "127.0.0.1:1"
		req.Header.Set("X-Forwarded-For", "192.0.2.44")
		rw := httptest.NewRecorder()
		b.ServeHTTP(rw, req)
		if passed {
			t.Fatalf("%s: origin ran; the stored ban must answer", method)
		}
		if rw.Code != http.StatusTooManyRequests {
			t.Fatalf("%s: status=%d want 429", method, rw.Code)
		}
		if got := rw.Header().Values("Retry-After"); len(got) != 0 {
			t.Fatalf("%s: Retry-After=%q, want none on a ban", method, got)
		}
	}
}
