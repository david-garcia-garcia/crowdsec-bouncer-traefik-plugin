package bouncer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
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
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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
	if testVerdict(rw.Header().Get("X-Remediation")) != "a=ban,r=appsec-failure" {
		t.Fatalf("header=%q want a=ban,r=appsec-failure", testVerdict(rw.Header().Get("X-Remediation")))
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
		if rw.Code != http.StatusForbidden || testVerdict(rw.Header().Get("X-Remediation")) != "a=ban,r=captcha-downgrade" {
			t.Fatalf("%s: status=%d header=%q want 403 a=ban,r=captcha-downgrade", tc.reason, rw.Code, testVerdict(rw.Header().Get("X-Remediation")))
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
	if !*passed || hits.Load() != 0 || testVerdict(rw.Header().Get("X-Remediation")) != "a=pass" {
		t.Fatalf("bypass must skip the sidecar: passed=%v hits=%d header=%q", *passed, hits.Load(), testVerdict(rw.Header().Get("X-Remediation")))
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
	if *passed || hits.Load() != 0 || testVerdict(rw.Header().Get("X-Remediation")) != "a=captcha,r=rules" {
		t.Fatalf("unsolved captcha: passed=%v sidecar=%d header=%q", *passed, hits.Load(), testVerdict(rw.Header().Get("X-Remediation")))
	}
}

// TestServeModSec_clientBodyErrorsAreNotBans mirrors TestHandleNextServeHTTP_clientBodyRead and
// TestHandleNextServeHTTP_clientDisconnected: whatever the failure action, a body the client did not
// send whole is a 400 or a 499, never a sidecar call, a ban, or a dropped count.
func TestServeModSec_clientBodyErrorsAreNotBans(t *testing.T) {
	for _, failureAction := range []string{configuration.FailureActionBan, configuration.FailureActionPassthrough, configuration.FailureActionCaptcha} {
		for _, tc := range []struct {
			name       string
			readErr    error
			wantStatus int
			wantHeader string
		}{
			{"body-read", errors.New("malformed chunked encoding"), http.StatusBadRequest, "a=error,r=client-body-read"},
			{"server-read-timeout", os.ErrDeadlineExceeded, http.StatusBadRequest, "a=error,r=server-read-timeout"},
			{"disconnect", context.Canceled, statusClientClosedRequest, "a=error,r=client-disconnected"},
		} {
			t.Run(failureAction+"/"+tc.name, func(t *testing.T) {
				var hits atomic.Int32
				b, passed := testModsecBouncer(t, failureAction, nil)
				bindTestCaptcha(b, testCaptchaClient(t, "/fast.js", "", "", nil))
				bindTestModSec(b, countingModsec(t, &hits))
				lapiClient := withTestMetrics(b)
				req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", failingBodyForDisconnectTest{err: tc.readErr})
				req.ContentLength = 100
				rw := httptest.NewRecorder()
				continueAfterLAPIForTest(b, rw, testClientRequest(req, "203.0.113.40"))
				if *passed || hits.Load() != 0 {
					t.Fatalf("passed=%v sidecar=%d want neither", *passed, hits.Load())
				}
				assertClientBodyErrorAnswer(t, rw, tc.wantStatus, tc.wantHeader)
				for _, remediation := range []string{"ban", "captcha"} {
					if got := lapiClient.TestDroppedCount(lapi.OriginPluginModsecFailure, "ipv4", remediation); got != 0 {
						t.Fatalf("%s count=%d want 0", remediation, got)
					}
				}
			})
		}
	}
}

// assertClientBodyErrorAnswer checks the status and the verdict header.
func assertClientBodyErrorAnswer(t *testing.T, rw *httptest.ResponseRecorder, wantStatus int, wantHeader string) {
	t.Helper()
	if got := testVerdict(rw.Header().Get("X-Remediation")); got != wantHeader {
		t.Fatalf("header=%q want %q", got, wantHeader)
	}
	if rw.Code != wantStatus {
		t.Fatalf("status=%d want %d", rw.Code, wantStatus)
	}
}

// answerAfterLeaveWaf is a WAF that signals started, then allows the request 100 ms later. It counts the
// connections opened to it and the calls cut before it answered.
func answerAfterLeaveWaf(t *testing.T, started chan<- struct{}, conns, cut *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		select {
		case <-r.Context().Done():
			cut.Add(1)
		case <-time.After(100 * time.Millisecond):
		}
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

// bindWafLeg binds one WAF leg ("appsec" or "modsec") to the WAF at wafURL, over at most maxConnections.
func bindWafLeg(t *testing.T, b *Bouncer, leg, wafURL string, maxConnections int64, queue bool) {
	t.Helper()
	cfg := configuration.New()
	if leg == legModsec {
		cfg.ModsecEnabled = true
		cfg.ModsecURL = wafURL
		cfg.ModsecQueueEnabled = queue
		cfg.ModsecMaxConnections = maxConnections
		client, err := modsecurity.New(cfg, logger.New("ERROR"), "test", "n", "k")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		bindTestModSec(b, client)
		return
	}
	cfg.AppsecEnabled = true
	cfg.AppsecScheme = "http"
	cfg.AppsecHost = strings.TrimPrefix(wafURL, "http://")
	cfg.AppsecMaxConnections = maxConnections
	cfg.AppsecQueueEnabled = queue
	client, err := appsec.New(cfg, logger.New("ERROR"), "test", "n", "k")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	bindTestAppSec(b, client)
}

// TestServeHTTP_clientLeavingKeepsTheWafConnection proves that on each WAF leg a client that leaves does not
// cut the WAF call: the WAF answers and its connection is reused. Over HTTP/1.1 a cut call closes its
// connection, so clients that leave would cost one local port each.
func TestServeHTTP_clientLeavingKeepsTheWafConnection(t *testing.T) {
	for _, leg := range []string{legAppsec, legModsec} {
		t.Run(leg, func(t *testing.T) {
			var conns, cut atomic.Int32
			started := make(chan struct{}, 1)
			waf := answerAfterLeaveWaf(t, started, &conns, &cut)
			b, _ := testModsecBouncer(t, configuration.FailureActionBan, nil)
			bindWafLeg(t, b, leg, waf.URL, 128, false)
			for range 3 {
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() {
					defer close(done)
					req := testModsecRequest("/").WithContext(ctx)
					continueAfterLAPIForTest(b, httptest.NewRecorder(), testClientRequest(req, "203.0.113.40"))
				}()
				<-started
				cancel()
				<-done
			}
			if cut.Load() != 0 || conns.Load() != 1 {
				t.Fatalf("calls cut=%d want 0, WAF connections=%d want 1", cut.Load(), conns.Load())
			}
		})
	}
}

// TestServeHTTP_clientLeavingTheQueue proves what happens on each WAF leg to a call that waits for a connection
// when its client leaves. With the leg's queue enabled it ends at once and the WAF never receives it. By default
// the WAF still inspects it, over at most the leg's connections.
func TestServeHTTP_clientLeavingTheQueue(t *testing.T) {
	for _, tc := range []struct {
		leg      string
		queue    bool
		wantHits int32
	}{{legAppsec, true, 2}, {legModsec, true, 2}, {legAppsec, false, 3}, {legModsec, false, 3}} {
		t.Run(fmt.Sprintf("%s/queue=%t", tc.leg, tc.queue), func(t *testing.T) {
			var hits, active, most atomic.Int32
			started, release := make(chan struct{}, 3), make(chan struct{})
			waf := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				hits.Add(1)
				if now := active.Add(1); now > most.Load() {
					most.Store(now)
				}
				defer active.Add(-1)
				started <- struct{}{}
				<-release
			}))
			defer waf.Close()
			b, _ := testModsecBouncer(t, configuration.FailureActionBan, nil)
			b.next = http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}) // two calls can pass at once
			bindWafLeg(t, b, tc.leg, waf.URL, 1, tc.queue)
			serve := func(ctx context.Context) <-chan struct{} {
				done := make(chan struct{})
				go func() {
					defer close(done)
					req := testModsecRequest("/").WithContext(ctx)
					continueAfterLAPIForTest(b, httptest.NewRecorder(), testClientRequest(req, "203.0.113.40"))
				}()
				return done
			}
			holder := serve(context.Background())
			<-started
			ctx, cancel := context.WithCancel(context.Background())
			waiting := serve(ctx)
			time.Sleep(50 * time.Millisecond) // let the call wait for the connection
			cancel()
			if tc.queue {
				select {
				case <-waiting:
				case <-time.After(time.Second):
					t.Error("the queued call outlived its client")
				}
			}
			close(release)
			<-holder
			<-waiting
			<-serve(context.Background()) // passes through after the one that left
			if hits.Load() != tc.wantHits || most.Load() != 1 {
				t.Fatalf("WAF calls=%d at once=%d want %d and 1", hits.Load(), most.Load(), tc.wantHits)
			}
		})
	}
}
