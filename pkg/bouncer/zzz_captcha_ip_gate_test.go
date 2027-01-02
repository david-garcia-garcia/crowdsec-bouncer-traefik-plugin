package bouncer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/admission"
	captcha "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/captcha"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ratelimit"
)

// testIPGateCaptcha opens a captcha in gate mode ip on redis, whose provider accepts every answer.
// outageAction is both its failure and its backoff action; empty keeps the default.
func testIPGateCaptcha(t *testing.T, redis *connectiontest.Redis, outageAction string) *captcha.Client {
	t.Helper()
	siteverify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	t.Cleanup(siteverify.Close)
	page := filepath.Join(t.TempDir(), "captcha.html")
	if err := os.WriteFile(page, []byte("CAPTCHA_CHALLENGE_PAGE"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := configuration.New()
	cfg.CaptchaEnabled = true
	cfg.CaptchaProvider = configuration.CustomProvider
	cfg.CaptchaSiteKey = "site"
	cfg.CaptchaSecretKey = "secret"
	cfg.CaptchaFilePath = page
	cfg.CaptchaCustomJsURL = "/fast.js"
	cfg.CaptchaCustomKey = "dummy"
	cfg.CaptchaCustomResponse = "dummy-captcha-response"
	cfg.CaptchaCustomValidateURL = siteverify.URL
	cfg.CaptchaGateMode = configuration.CaptchaGateModeIP
	cfg.CaptchaRedisHost = redis.Addr()
	cfg.CaptchaRedisFailureAction = outageAction
	cfg.CaptchaRedisBackOffAction = outageAction
	client, err := captcha.Open(context.Background(), cfg, logger.New("ERROR"), t.Name(), "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

// TestRateLimit_captchaBucketInIPGateMode proves the rate limit in gate mode ip: under the limit no request
// reads Redis; over it the challenge is served until the IP solves it, then its requests continue without a
// cookie and the ratelimit bucket still applies.
func TestRateLimit_captchaBucketInIPGateMode(t *testing.T) {
	redis := connectiontest.NewRedis(t)
	fixture := newTestRateLimitFixture(t, []ratelimit.BucketRule{perIPSoftTestCaptchaBucket(1), perIPTestBucket("per-ip-hard", 4)}, nil)
	bindTestCaptcha(fixture.b, testIPGateCaptcha(t, redis, ""))

	if fixture.serve(http.MethodGet, "/", testCaptchaRemoteIP); !fixture.next.called || len(redis.Commands()) != 0 {
		t.Fatalf("under the limit: next=%v, Redis commands %q, want none", fixture.next.called, redis.Commands())
	}
	if fixture.serve(http.MethodGet, "/", testCaptchaRemoteIP); fixture.next.called {
		t.Fatal("over the limit an unsolved client must get the challenge")
	}
	if rw := fixture.serveRequest(solvedChallengeFormPost(), testCaptchaRemoteIP); rw.Code != http.StatusFound || hasGateCookie(rw) {
		t.Fatalf("solve: status %d, gate cookie %v; want 302 without a cookie", rw.Code, hasGateCookie(rw))
	}
	for request := 3; request <= 4; request++ {
		rw := fixture.serve(http.MethodGet, "/", testCaptchaRemoteIP)
		if !fixture.next.called {
			t.Fatalf("request %d of a solved IP must continue, got %d", request, rw.Code)
		}
	}
	if rw := fixture.serve(http.MethodGet, "/", testCaptchaRemoteIP); rw.Code != http.StatusTooManyRequests {
		t.Fatalf("over the hard limit: status %d, want 429", rw.Code)
	}
}

// TestCaptchaRedisOutage_action proves what a visitor who is due a captcha gets while the captcha Redis is
// down, before and after the gate trips. With passthrough a posted form is still answered by the captcha.
func TestCaptchaRedisOutage_action(t *testing.T) {
	for _, testCase := range []struct {
		action              string
		wantCode            int
		wantNext            bool
		wantHeader          string
		wantHeaderAfterTrip string
		wantPostCode        int
	}{
		{"", http.StatusOK, false, "a=captcha,r=appsec", "a=captcha,r=appsec", http.StatusFound},
		{configuration.FailureActionPassthrough, http.StatusOK, true, "", "", http.StatusFound},
		{configuration.FailureActionBan, http.StatusForbidden, false, "a=ban,r=captcha-failure", "a=ban,r=captcha-backoff", http.StatusForbidden},
	} {
		t.Run("action="+testCase.action, func(t *testing.T) {
			redis := connectiontest.NewRedis(t)
			b, next, _ := testAppsecVerdictBouncer(t, appsecAnswers(http.StatusForbidden, appsecCaptchaEnvelope), testIPGateCaptcha(t, redis, testCase.action))
			redis.SetFailing(true)
			visit := func(wantHeader string) {
				t.Helper()
				next.called = false
				rw := httptest.NewRecorder()
				continueAfterLAPIForTest(b, rw, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil), testCaptchaRemoteIP))
				if rw.Code != testCase.wantCode || next.called != testCase.wantNext || testVerdict(rw.Header().Get("X-Remediation")) != wantHeader {
					t.Fatalf("status %d, next %v, header %q; want %d, %v, %q", rw.Code, next.called, testVerdict(rw.Header().Get("X-Remediation")), testCase.wantCode, testCase.wantNext, wantHeader)
				}
			}
			visit(testCase.wantHeader)
			for range admission.TripFailures {
				visitDiscard(b)
			}
			visit(testCase.wantHeaderAfterTrip)
			next.called = false
			rw := httptest.NewRecorder()
			continueAfterLAPIForTest(b, rw, testClientRequest(solvedChallengeFormPost(), testCaptchaRemoteIP))
			if rw.Code != testCase.wantPostCode || next.called {
				t.Fatalf("posted form: status %d, next %v; want %d from the captcha", rw.Code, next.called, testCase.wantPostCode)
			}
		})
	}
}

// visitDiscard sends one request that is due a captcha and ignores the answer.
func visitDiscard(b *Bouncer) {
	continueAfterLAPIForTest(b, httptest.NewRecorder(), testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil), testCaptchaRemoteIP))
}
