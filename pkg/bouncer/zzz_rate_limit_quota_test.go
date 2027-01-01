package bouncer

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ratelimit"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

// newTestQuotaFixture is newTestRateLimitFixture with rateLimitQuotaHeaders on.
func newTestQuotaFixture(t *testing.T, buckets []ratelimit.BucketRule) *testRateLimitFixture {
	t.Helper()
	return newTestRateLimitFixture(t, buckets, func(cfg *configuration.Config) { cfg.RateLimitQuotaHeaders = true })
}

// assertQuotaHeaders fails unless header has each quota header exactly once: limit, remaining, the test
// bucket's window (60) and testRateLimitReset rounded up (15).
func assertQuotaHeaders(t *testing.T, step string, header http.Header, limit, remaining string) {
	t.Helper()
	for name, want := range map[string]string{"X-RateLimit-Limit": limit, "X-RateLimit-Remaining": remaining, "X-RateLimit-Period": "60", "X-RateLimit-Reset": "15"} {
		if got := header.Values(name); !reflect.DeepEqual(got, []string{want}) {
			t.Fatalf("%s: %s=%q want one line %q", step, name, got, want)
		}
	}
}

// assertNoQuotaHeaders fails when header has any quota header.
func assertNoQuotaHeaders(t *testing.T, step string, header http.Header) {
	t.Helper()
	for name := range header {
		if strings.HasPrefix(strings.ToLower(name), "x-ratelimit-") {
			t.Fatalf("%s: unexpected header %s=%q", step, name, header.Values(name))
		}
	}
}

// TestRateLimit_quotaHeadersOnAllowedAndDenied proves the setting puts the four headers on an allowed and on
// a 429 response, with Retry-After still following rateLimitResponseHeaders, and that without it neither
// response carries any.
func TestRateLimit_quotaHeadersOnAllowedAndDenied(t *testing.T) {
	for _, tc := range []struct {
		name            string
		quotaHeaders    bool
		responseHeaders bool
		wantRetryAfter  string
	}{
		{name: "on", quotaHeaders: true, responseHeaders: true, wantRetryAfter: "8"},
		{name: "on without Retry-After", quotaHeaders: true},
		{name: "default is off", responseHeaders: true, wantRetryAfter: "8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newTestRateLimitFixture(t, []ratelimit.BucketRule{perIPTestBucket("per-ip", 2)}, func(cfg *configuration.Config) {
				cfg.RateLimitResponseHeaders = tc.responseHeaders
				if tc.quotaHeaders {
					cfg.RateLimitQuotaHeaders = true
				}
			})
			allowed := fixture.serve(http.MethodGet, "/", testRateLimitClientIP)
			if !fixture.next.called {
				t.Fatalf("first request: status %d, want the backend", allowed.Code)
			}
			fixture.serve(http.MethodGet, "/", testRateLimitClientIP)
			denied := fixture.serve(http.MethodGet, "/", testRateLimitClientIP)
			if denied.Code != http.StatusTooManyRequests || denied.Header().Get("Retry-After") != tc.wantRetryAfter {
				t.Fatalf("third request: status %d Retry-After %q, want 429 and %q", denied.Code, denied.Header().Get("Retry-After"), tc.wantRetryAfter)
			}
			if !tc.quotaHeaders {
				assertNoQuotaHeaders(t, "allowed", allowed.Header())
				assertNoQuotaHeaders(t, "denied", denied.Header())
				return
			}
			assertQuotaHeaders(t, "allowed", allowed.Header(), "2", "1")
			assertQuotaHeaders(t, "denied", denied.Header(), "2", "0")
		})
	}
}

// TestRateLimit_quotaHeadersOnTheCaptchaPage proves the challenge page of a captcha bucket carries that
// bucket's quota and no Retry-After.
func TestRateLimit_quotaHeadersOnTheCaptchaPage(t *testing.T) {
	fixture := newTestQuotaFixture(t, []ratelimit.BucketRule{perIPSoftTestCaptchaBucket(1), perIPTestBucket("per-ip-hard", 9)})
	fixture.bindUsableTestCaptcha(t)
	fixture.serve(http.MethodGet, "/", testRateLimitClientIP)
	rw := fixture.serve(http.MethodGet, "/", testRateLimitClientIP)
	if testVerdict(rw.Header().Get("X-Remediation")) != "a=captcha,r=ratelimit,b=per-ip-soft" || rw.Header().Get("Retry-After") != "" {
		t.Fatalf("header %q Retry-After %q, want the challenge without Retry-After", rw.Header().Get("X-Remediation"), rw.Header().Get("Retry-After"))
	}
	assertQuotaHeaders(t, "challenge page", rw.Header(), "1", "0")
}

// TestRateLimit_noQuotaHeadersOnUncountedRequests proves a request that no bucket counted carries none of the headers.
func TestRateLimit_noQuotaHeadersOnUncountedRequests(t *testing.T) {
	pathBucket := perIPTestBucket("api", 5)
	pathBucket.Path = "^/api/"
	for _, tc := range []struct {
		name    string
		bucket  ratelimit.BucketRule
		prepare func(*testRateLimitFixture)
	}{
		{name: "bypassRateLimit", bucket: perIPTestBucket("per-ip", 5), prepare: func(fixture *testRateLimitFixture) {
			fixture.b.actionRules = mustPathAction(t, "health", "^/", httprule.ActionBypassRateLimit)
		}},
		{name: "owner not published", bucket: perIPTestBucket("per-ip", 5), prepare: func(fixture *testRateLimitFixture) {
			fixture.b.ReceiveRateLimit(reclaim.Published{Value: (*ratelimit.Client)(nil)})
		}},
		{name: "ban rule before the rate limit", bucket: perIPTestBucket("per-ip", 5), prepare: func(fixture *testRateLimitFixture) {
			fixture.b.actionRules = mustPathAction(t, "ban", "^/", httprule.ActionBan)
		}},
		{name: "no matching bucket", bucket: pathBucket, prepare: func(*testRateLimitFixture) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newTestQuotaFixture(t, []ratelimit.BucketRule{tc.bucket})
			tc.prepare(fixture)
			assertNoQuotaHeaders(t, tc.name, fixture.serve(http.MethodGet, "/", testRateLimitClientIP).Header())
		})
	}
	t.Run("challenge-form POST", func(t *testing.T) {
		fixture := newTestQuotaFixture(t, []ratelimit.BucketRule{perIPSoftTestCaptchaBucket(1)})
		fixture.bindUsableTestCaptcha(t)
		for _, form := range []func() *http.Request{challengeMarkerPost, solvedChallengeFormPost} {
			rw := fixture.serveRequest(form(), testRateLimitClientIP)
			if fixture.next.called || fixture.counter.takes.Load() != 0 {
				t.Fatalf("status %d next=%v, want the captcha gate to answer uncounted", rw.Code, fixture.next.called)
			}
			assertNoQuotaHeaders(t, "challenge form", rw.Header())
		}
	})
}

// TestRateLimit_noQuotaHeadersOnACounterError proves no failure action carries the headers, also when a
// first bucket counted the request before the second one failed.
func TestRateLimit_noQuotaHeadersOnACounterError(t *testing.T) {
	for _, action := range []string{configuration.FailureActionPassthrough, configuration.FailureActionBan, configuration.FailureActionCaptcha} {
		t.Run(action, func(t *testing.T) {
			fixture := newTestRateLimitFixture(t, []ratelimit.BucketRule{perIPTestBucket("counted", 5), perIPTestBucket("fails", 5)}, func(cfg *configuration.Config) {
				cfg.RateLimitQuotaHeaders = true
				cfg.RateLimitFailureAction = action
			})
			fixture.bindUsableTestCaptcha(t)
			fixture.counter.failBucket = "fails"
			rw := fixture.serve(http.MethodGet, "/", testRateLimitClientIP)
			if fixture.counter.takes.Load() != 2 || fixture.next.called != (action == configuration.FailureActionPassthrough) {
				t.Fatalf("takes=%d next=%v status=%d, want 2 takes and failure action %s", fixture.counter.takes.Load(), fixture.next.called, rw.Code, action)
			}
			assertNoQuotaHeaders(t, action, rw.Header())
		})
	}
}

// TestRateLimit_quotaHeadersOnLaterAnswers proves an AppSec ban, a ModSecurity block, and the
// page of a captcha rule, all answered after the rate limit let the request through, carry the headers once
// each; a WAF header of the same name replaces the plugin's.
func TestRateLimit_quotaHeadersOnLaterAnswers(t *testing.T) {
	bindAppSec := func(t *testing.T, fixture *testRateLimitFixture, status int, body string) {
		t.Helper()
		server := httptest.NewServer(appsecAnswers(status, body))
		t.Cleanup(server.Close)
		serverURL, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		bindTestAppSec(fixture.b, appsec.NewTestClient(serverURL, server.Client(), logger.New("ERROR")))
	}
	for _, tc := range []struct {
		name          string
		prepare       func(*testing.T, *testRateLimitFixture)
		wantHeader    string
		wantRemaining string
	}{
		{name: "AppSec ban", wantHeader: "a=ban,r=appsec", wantRemaining: "4", prepare: func(t *testing.T, fixture *testRateLimitFixture) {
			t.Helper()
			bindAppSec(t, fixture, http.StatusForbidden, `{"action":"ban","http_status":403}`)
		}},
		{name: "ModSecurity block", wantHeader: "a=ban,r=modsec", wantRemaining: "4", prepare: func(t *testing.T, fixture *testRateLimitFixture) {
			t.Helper()
			bindTestModSec(fixture.b, blockingModsec(t))
		}},
		{name: "ModSecurity block with the same header", wantHeader: "a=ban,r=modsec", wantRemaining: "77", prepare: func(t *testing.T, fixture *testRateLimitFixture) {
			t.Helper()
			bindTestModSec(fixture.b, modsecWithSidecar(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Ratelimit-Remaining", "77")
				http.Error(w, "crs-page", http.StatusForbidden)
			}, 0))
		}},
		{name: "captcha rule", wantHeader: "a=captcha,r=rules", wantRemaining: "4", prepare: func(t *testing.T, fixture *testRateLimitFixture) {
			t.Helper()
			fixture.bindUsableTestCaptcha(t)
			fixture.b.actionRules = mustPathAction(t, "site-captcha", "^/", httprule.ActionCaptcha)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newTestQuotaFixture(t, []ratelimit.BucketRule{perIPTestBucket("per-ip", 5)})
			tc.prepare(t, fixture)
			rw := fixture.serve(http.MethodGet, "/?test=../etc", testRateLimitClientIP)
			if fixture.next.called || testVerdict(rw.Header().Get("X-Remediation")) != tc.wantHeader {
				t.Fatalf("next=%v status=%d header %q, want %q", fixture.next.called, rw.Code, rw.Header().Get("X-Remediation"), tc.wantHeader)
			}
			assertQuotaHeaders(t, tc.name, rw.Header(), "5", tc.wantRemaining)
		})
	}
}

// TestRateLimit_backendQuotaHeadersAreKept proves that behind Go's ReverseProxy an allowed response carries
// each header once, and that a backend sending the same name gives two lines, the plugin's first.
func TestRateLimit_backendQuotaHeadersAreKept(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/limited-backend" {
			w.Header().Set("X-Ratelimit-Limit", "5")
		}
	}))
	t.Cleanup(backend.Close)
	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	fixture := newTestQuotaFixture(t, []ratelimit.BucketRule{perIPTestBucket("per-ip", 9)})
	fixture.b.next = httputil.NewSingleHostReverseProxy(backendURL)

	plain := fixture.serve(http.MethodGet, "/", testRateLimitClientIP)
	if plain.Code != http.StatusOK {
		t.Fatalf("status %d want 200", plain.Code)
	}
	assertQuotaHeaders(t, "plain backend", plain.Header(), "9", "8")
	same := fixture.serve(http.MethodGet, "/limited-backend", testRateLimitClientIP)
	if got := same.Header().Values("X-Ratelimit-Limit"); !reflect.DeepEqual(got, []string{"9", "5"}) {
		t.Fatalf("X-RateLimit-Limit=%q, want the plugin's 9 first and the backend's 5 second", got)
	}
}

// TestRateLimit_noQuotaHeadersWhileObserving proves a router that observes the rate limit counts and sends
// none of the headers, within the limit, over it, and on a later answer.
func TestRateLimit_noQuotaHeadersWhileObserving(t *testing.T) {
	for name, observe := range map[string]func(*configuration.Config){
		"bouncerObserveOnly":          func(cfg *configuration.Config) { cfg.BouncerObserveOnly = true },
		"bouncerRateLimitObserveOnly": observeRateLimit,
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newTestRateLimitFixture(t, []ratelimit.BucketRule{perIPTestBucket("per-ip", 1)}, func(cfg *configuration.Config) {
				cfg.RateLimitQuotaHeaders = true
				observe(cfg)
			})
			for _, step := range []string{"within the limit", "over the limit"} {
				rw := fixture.serve(http.MethodGet, "/", testRateLimitClientIP)
				if !fixture.next.called || rw.Code != http.StatusOK {
					t.Fatalf("%s: next=%v status=%d, want the backend", step, fixture.next.called, rw.Code)
				}
				assertNoQuotaHeaders(t, step, rw.Header())
			}
			if takes := fixture.counter.takes.Load(); takes != 2 {
				t.Fatalf("takes=%d want 2: observing still counts", takes)
			}
			if name == "bouncerObserveOnly" {
				return
			}
			// ModSecurity enforces here, so it answers after the observed rate limit.
			bindTestModSec(fixture.b, blockingModsec(t))
			rw := fixture.serve(http.MethodGet, "/?test=../etc", testRateLimitClientIP)
			if rw.Code != http.StatusForbidden {
				t.Fatalf("status %d want the ModSecurity block", rw.Code)
			}
			assertNoQuotaHeaders(t, "ModSecurity block", rw.Header())
		})
	}
}
