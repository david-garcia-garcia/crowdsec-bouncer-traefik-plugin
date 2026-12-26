package bouncer

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/admission"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ip"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/modsecurity"
)

// These tests give the ModSec leg the cases the AppSec leg already has, so both WAFs are held to one rule.

// countingModsec binds a sidecar that counts its calls and blocks a query with ../etc.
func countingModsec(t *testing.T, hits *atomic.Int32) *modsecurity.Client {
	t.Helper()
	return modsecWithSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if strings.Contains(r.URL.RawQuery, "../etc") {
			http.Error(w, "crs-page", http.StatusForbidden)
		}
	}, 0)
}

// countingAppsec returns an AppSec client that counts its calls and allows every request.
func countingAppsec(t *testing.T, hits *atomic.Int32) *appsec.Client {
	t.Helper()
	srv := connectiontest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"action":"allow"}`))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return appsec.NewTestClient(u, srv.Client(), logger.New("ERROR"))
}

// withTestMetrics binds a LAPI client that only counts drops. continueAfterLAPIForTest never queries it.
func withTestMetrics(b *Bouncer) *lapi.Client {
	lapiClient, _ := lapi.NewTestClient(logger.New("ERROR"))
	lapi.AttachTestMetricsReporter(lapiClient)
	bindTestLAPI(b, lapiClient)
	return lapiClient
}

func serveModsecAfterLAPI(b *Bouncer, target string) *httptest.ResponseRecorder {
	rw := httptest.NewRecorder()
	continueAfterLAPIForTest(b, rw, testClientRequest(testModsecRequest(target), "203.0.113.40"))
	return rw
}

// TestServeHTTP_modsecDropsCountUnderTheirOrigins proves a sidecar block counts under modsec, and a
// failure action under plugin:modsec_failure with its remediation, as AppSec counts appsec and
// plugin:appsec_failure.
func TestServeHTTP_modsecDropsCountUnderTheirOrigins(t *testing.T) {
	var hits atomic.Int32
	b, _ := testModsecBouncer(t, configuration.FailureActionPassthrough, nil)
	bindTestModSec(b, countingModsec(t, &hits))
	lapiClient := withTestMetrics(b)
	if rw := serveModsecAfterLAPI(b, "/?test=../etc"); rw.Code != http.StatusForbidden {
		t.Fatalf("status=%d want 403", rw.Code)
	}
	if got := lapiClient.TestDroppedCount("modsec", "ipv4", "ban"); got != 1 {
		t.Fatalf("modsec ban count=%d want 1", got)
	}

	failHits := 0
	for _, tc := range []struct{ action, remediation string }{
		{configuration.FailureActionBan, "ban"},
		{configuration.FailureActionCaptcha, "captcha"},
	} {
		b, _ := testModsecBouncer(t, tc.action, nil)
		bindTestCaptcha(b, testCaptchaClient(t, "/fast.js", "", "", nil))
		bindTestModSec(b, failingModsec(t, 0, &failHits))
		lapiClient := withTestMetrics(b)
		serveModsecAfterLAPI(b, "/")
		if got := lapiClient.TestDroppedCount(lapi.OriginPluginModsecFailure, "ipv4", tc.remediation); got != 1 {
			t.Fatalf("%s: %s %s count=%d want 1", tc.action, lapi.OriginPluginModsecFailure, tc.remediation, got)
		}
	}
}

// TestServeHTTP_appsecFailureDropCountsUnderFailureOrigin is the AppSec half of the test above.
func TestServeHTTP_appsecFailureDropCountsUnderFailureOrigin(t *testing.T) {
	b, _ := testModsecBouncer(t, configuration.FailureActionPassthrough, nil)
	b.appsecFailureAction = configuration.FailureActionBan
	bindTestAppSec(b, nil)
	b.appsecLeg.subscribed = true
	lapiClient := withTestMetrics(b)
	rw := serveModsecAfterLAPI(b, "/")
	if rw.Header().Get("X-Remediation") != "a=ban,r=appsec-failure" {
		t.Fatalf("header=%q want a=ban,r=appsec-failure", rw.Header().Get("X-Remediation"))
	}
	if got := lapiClient.TestDroppedCount(lapi.OriginPluginAppsecFailure, "ipv4", "ban"); got != 1 {
		t.Fatalf("%s ban count=%d want 1", lapi.OriginPluginAppsecFailure, got)
	}
}

// TestServeHTTP_wafFailureCaptchaDowngradeNamesItsLeg proves the ban page of a failure-action captcha
// that has no usable captcha client gets the failing leg as RemediationReason, not LAPI.
func TestServeHTTP_wafFailureCaptchaDowngradeNamesItsLeg(t *testing.T) {
	for _, tc := range []struct {
		reason string
		setup  func(*Bouncer)
	}{
		{configuration.ReasonAPPSEC, func(b *Bouncer) {
			b.appsecFailureAction = configuration.FailureActionCaptcha
			b.appsecLeg.subscribed = true
		}},
		{configuration.ReasonMODSEC, func(b *Bouncer) {
			b.modsecFailureAction = configuration.FailureActionCaptcha
			b.modsecLeg.subscribed = true
		}},
	} {
		// The leg is subscribed with no published client, so its failure action applies.
		b, _ := testModsecBouncer(t, configuration.FailureActionPassthrough, nil)
		tc.setup(b)
		rw := serveModsecAfterLAPI(b, "/")
		if rw.Code != http.StatusForbidden || rw.Header().Get("X-Remediation") != "a=ban,r=captcha-downgrade" {
			t.Fatalf("%s: status=%d header=%q want 403 a=ban,r=captcha-downgrade", tc.reason, rw.Code, rw.Header().Get("X-Remediation"))
		}
		if body := rw.Body.String(); body != "banned "+tc.reason {
			t.Fatalf("body=%q want RemediationReason %s", body, tc.reason)
		}
	}
}

// TestServeModSecAmbiguousPathStillInspects mirrors TestServeAppSecAmbiguousPathStillQueriesAppsec:
// a bypassModsec path rule skips nothing on a path with more than one reading.
func TestServeModSecAmbiguousPathStillInspects(t *testing.T) {
	var hits atomic.Int32
	b, _ := testModsecBouncer(t, configuration.FailureActionPassthrough, nil)
	bindTestModSec(b, countingModsec(t, &hits))
	b.actionRules = mustPathAction(t, "healthz", "^/healthz(/|$)", httprule.ActionBypassModsec)
	for _, tc := range []struct {
		target   string
		wantHits int32
	}{
		{"/healthz", 0},
		{"/healthz/live", 0},
		{"/healthz/..;/admin", 1},
		{"/healthz/..%5Cadmin", 1},
		{"/healthz%2Fadmin", 1},
	} {
		hits.Store(0)
		serveModsecAfterLAPI(b, tc.target)
		if got := hits.Load(); got != tc.wantHits {
			t.Errorf("%s: sidecar calls=%d want %d", tc.target, got, tc.wantHits)
		}
	}
}

// TestServeHTTP_bypassSkipsModsec proves the bypass token skips ModSec as well as LAPI and AppSec.
func TestServeHTTP_bypassSkipsModsec(t *testing.T) {
	var hits atomic.Int32
	b, passed := testModsecBouncer(t, configuration.FailureActionBan, []httprule.ActionRule{{
		Name: "all", Action: []string{httprule.ActionBypass}, Rule: httprule.Rule{Path: "^/skip$"},
	}})
	bindTestModSec(b, countingModsec(t, &hits))
	rw := httptest.NewRecorder()
	b.ServeHTTP(rw, testModsecRequest("/skip?test=../etc"))
	if !*passed || hits.Load() != 0 || rw.Header().Get("X-Remediation") != "" {
		t.Fatalf("bypass must skip the sidecar: passed=%v hits=%d header=%q", *passed, hits.Load(), rw.Header().Get("X-Remediation"))
	}
}

// TestServeHTTP_trustedIPSkipsBothWafs proves a trusted client reaches the origin with no AppSec query
// and no sidecar call, even on a request either WAF would block.
func TestServeHTTP_trustedIPSkipsBothWafs(t *testing.T) {
	var appsecHits, modsecHits atomic.Int32
	b, passed := testModsecBouncer(t, configuration.FailureActionBan, nil)
	trusted, err := ip.NewChecker(b.log, []string{"203.0.113.40"})
	if err != nil {
		t.Fatal(err)
	}
	b.trustedClients = &ip.PoolStrategy{Checker: trusted}
	bindTestAppSec(b, countingAppsec(t, &appsecHits))
	bindTestModSec(b, countingModsec(t, &modsecHits))
	b.ServeHTTP(httptest.NewRecorder(), testModsecRequest("/?test=../etc"))
	if !*passed || appsecHits.Load() != 0 || modsecHits.Load() != 0 {
		t.Fatalf("trusted client: passed=%v appsec=%d modsec=%d", *passed, appsecHits.Load(), modsecHits.Load())
	}
}

// TestServeHTTP_unsolvedCaptchaRuleDoesNotCallModsec proves the captcha gate answers before the sidecar.
func TestServeHTTP_unsolvedCaptchaRuleDoesNotCallModsec(t *testing.T) {
	var hits atomic.Int32
	b, passed := testModsecBouncer(t, configuration.FailureActionPassthrough, []httprule.ActionRule{{
		Name: "gate", Action: []string{httprule.ActionCaptcha}, Rule: httprule.Rule{Path: "^/"},
	}})
	bindTestCaptcha(b, testCaptchaClient(t, "/fast.js", "", "", nil))
	bindTestModSec(b, countingModsec(t, &hits))
	rw := httptest.NewRecorder()
	b.ServeHTTP(rw, testModsecRequest("/?test=../etc"))
	if *passed || hits.Load() != 0 || rw.Header().Get("X-Remediation") != "a=captcha,r=rules" {
		t.Fatalf("unsolved captcha: passed=%v sidecar=%d header=%q", *passed, hits.Load(), rw.Header().Get("X-Remediation"))
	}
}

// TestServeModSec_clientBodyErrorsAreNotBans mirrors TestHandleNextServeHTTP_clientBodyRead and
// TestHandleNextServeHTTP_clientDisconnected: whatever the failure action, a body the client did not
// send whole is a 400 or a silent drop, never a sidecar call, a ban, or a dropped count.
func TestServeModSec_clientBodyErrorsAreNotBans(t *testing.T) {
	for _, failureAction := range []string{configuration.FailureActionBan, configuration.FailureActionPassthrough, configuration.FailureActionCaptcha} {
		for _, tc := range []struct {
			name       string
			readErr    error
			wantHeader string
		}{
			{"body-read", errors.New("i/o timeout"), "a=error,r=client-body-read"},
			{"disconnect", context.Canceled, "a=error,r=client-disconnected"},
		} {
			t.Run(failureAction+"/"+tc.name, func(t *testing.T) {
				var hits atomic.Int32
				b, passed := testModsecBouncer(t, failureAction, nil)
				bindTestCaptcha(b, testCaptchaClient(t, "/fast.js", "", "", nil))
				bindTestModSec(b, countingModsec(t, &hits))
				lapiClient := withTestMetrics(b)
				req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", failingBodyForDisconnectTest{err: tc.readErr})
				req.ContentLength = 100
				rw := &statusWatchRecorder{ResponseRecorder: httptest.NewRecorder()}
				continueAfterLAPIForTest(b, rw, testClientRequest(req, "203.0.113.40"))
				if *passed || hits.Load() != 0 {
					t.Fatalf("passed=%v sidecar=%d want neither", *passed, hits.Load())
				}
				assertClientBodyErrorAnswer(t, rw, tc.wantHeader, tc.name == "disconnect")
				for _, remediation := range []string{"ban", "captcha"} {
					if got := lapiClient.TestDroppedCount(lapi.OriginPluginModsecFailure, "ipv4", remediation); got != 0 {
						t.Fatalf("%s count=%d want 0", remediation, got)
					}
				}
			})
		}
	}
}

// assertClientBodyErrorAnswer checks the header, then a 400 for a body-read error or no status for a disconnect.
func assertClientBodyErrorAnswer(t *testing.T, rw *statusWatchRecorder, wantHeader string, disconnect bool) {
	t.Helper()
	if got := rw.Header().Get("X-Remediation"); got != wantHeader {
		t.Fatalf("header=%q want %q", got, wantHeader)
	}
	if disconnect && rw.wroteStatus {
		t.Fatalf("disconnect must not WriteHeader, got %d", rw.Code)
	}
	if !disconnect && rw.Code != http.StatusBadRequest {
		t.Fatalf("status=%d want 400", rw.Code)
	}
}

// hangingWafBouncer binds one WAF leg ("appsec" or "modsec") with failure action ban, a 30 s HTTP timeout
// and a 30 s backoff. While hang is true its backend signals started and then never answers; otherwise it allows.
// conns counts the connections opened to it.
func hangingWafBouncer(t *testing.T, leg string, hang *atomic.Bool, started chan<- struct{}, conns *atomic.Int32) (*Bouncer, *bool) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if hang.Load() {
			started <- struct{}{}
			<-r.Context().Done()
		}
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	connectiontest.Start(srv)
	t.Cleanup(srv.Close)
	cfg := configuration.New()
	b, passed := testModsecBouncer(t, configuration.FailureActionBan, nil)
	if leg == legModsec {
		cfg.ModsecEnabled = true
		cfg.ModsecURL = srv.URL
		cfg.ModsecHTTPTimeout = "30s"
		cfg.ModsecUnhealthyBackOffPeriodSecs = 30
		client, err := modsecurity.New(cfg, logger.New("ERROR"), "test", "n", "k")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		bindTestModSec(b, client)
		return b, passed
	}
	cfg.AppsecEnabled = true
	cfg.AppsecScheme = "http"
	cfg.AppsecHost = strings.TrimPrefix(srv.URL, "http://")
	cfg.AppsecHTTPTimeout = "30s"
	cfg.AppsecUnhealthyBackOffPeriodSecs = 30
	client, err := appsec.New(cfg, logger.New("ERROR"), "test", "n", "k")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	b.appsecFailureAction = configuration.FailureActionBan
	bindTestAppSec(b, client)
	return b, passed
}

// TestServeHTTP_clientLeavingEndsTheWafCall proves that on each WAF leg a client that leaves ends the call
// at once instead of holding a backend connection until the leg's HTTP timeout. It is a client disconnect:
// no ban, no origin call, and nothing spent on the backoff gate. HTTP/2 keeps the connection, so every call
// shares one; over HTTP/1.1 each cancel would cost a new connection.
func TestServeHTTP_clientLeavingEndsTheWafCall(t *testing.T) {
	for _, leg := range []string{legAppsec, legModsec} {
		t.Run(leg, func(t *testing.T) {
			var conns atomic.Int32
			var hang atomic.Bool
			hang.Store(true)
			started := make(chan struct{}, 1)
			b, passed := hangingWafBouncer(t, leg, &hang, started, &conns)
			// More canceled calls than the failure budget.
			for i := range admission.TripFailures + 1 {
				assertCancelEndsWafCall(t, b, started, i+1)
			}
			if *passed {
				t.Fatal("a client that left must not reach origin")
			}
			hang.Store(false)
			rw := serveModsecAfterLAPI(b, "/")
			if !*passed {
				t.Fatalf("a later request must be inspected and allowed, header=%q", rw.Header().Get("X-Remediation"))
			}
			if got := conns.Load(); got != 1 {
				t.Fatalf("WAF connections=%d want 1", got)
			}
		})
	}
}

// assertCancelEndsWafCall serves one request, cancels it once the WAF holds it, and requires the
// client-disconnected answer well under the leg's 30 s HTTP timeout. The error alone does not prove it:
// a call that ignores the cancel ends with the same answer when it times out.
func assertCancelEndsWafCall(t *testing.T, b *Bouncer, started <-chan struct{}, attempt int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rw := &statusWatchRecorder{ResponseRecorder: httptest.NewRecorder()}
	done := make(chan struct{})
	go func() {
		defer close(done)
		continueAfterLAPIForTest(b, rw, testClientRequest(testModsecRequest("/").WithContext(ctx), "203.0.113.40"))
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatalf("request #%d did not reach the WAF", attempt)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("cancel #%d did not end the WAF call", attempt)
	}
	assertClientBodyErrorAnswer(t, rw, "a=error,r=client-disconnected", true)
}
