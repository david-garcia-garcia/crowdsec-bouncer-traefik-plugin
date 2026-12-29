package captcha

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/admission"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

const testSolverIP = "203.0.113.5"

// testIPGateConfig is a custom-provider captcha in gate mode ip, whose provider accepts every answer.
func testIPGateConfig(t *testing.T, redisHost string) *configuration.Config {
	t.Helper()
	siteverify := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write([]byte(`{"success":true}`))
	}))
	t.Cleanup(siteverify.Close)
	cfg := testOwnerConfig(t, "2s")
	cfg.CaptchaProvider = configuration.CustomProvider
	cfg.CaptchaCustomJsURL = "/fast.js"
	cfg.CaptchaCustomKey = "dummy"
	cfg.CaptchaCustomResponse = "token"
	cfg.CaptchaCustomValidateURL = siteverify.URL
	cfg.CaptchaGateMode = configuration.CaptchaGateModeIP
	cfg.CaptchaGateSecret = ""
	cfg.CaptchaRedisHost = redisHost
	return cfg
}

// openTestIPGate opens the captcha of cfg under middlewareName, as one Traefik replica does.
func openTestIPGate(t *testing.T, cfg *configuration.Config, log *slog.Logger, middlewareName string) *Client {
	t.Helper()
	reclaim.ResetForTestWith(0)
	logger.ResetDebounceForTest()
	t.Cleanup(func() { reclaim.ResetForTest() })
	client, err := Open(context.Background(), cfg, log, middlewareName, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

// solve posts a right answer from testSolverIP and returns the response.
func solve(client *Client) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/page", strings.NewReader("token=ok"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rw := httptest.NewRecorder()
	client.ServeHTTP(rw, testCaptchaRequest(req, testSolverIP), "", "", "")
	return rw
}

// passes reports whether a request without cookies from remoteIP passes the captcha.
func passes(client *Client, remoteIP string) bool {
	return client.Check(testCaptchaRequest(httptest.NewRequest(http.MethodGet, "/", nil), remoteIP))
}

// TestIPGate_solvePassesTheIPOnEveryReplica proves the mode: a solve sets no cookie, passes that IP only, and
// passes it on another replica of the same captcha. The entry expires with the grace period.
func TestIPGate_solvePassesTheIPOnEveryReplica(t *testing.T) {
	redis := connectiontest.NewRedis(t)
	cfg := testIPGateConfig(t, redis.Addr())
	client := openTestIPGate(t, cfg, slog.Default(), "edge")
	if passes(client, testSolverIP) {
		t.Fatal("an IP that solved nothing must not pass")
	}
	rw := solve(client)
	if rw.Code != http.StatusFound {
		t.Fatalf("solve: status %d, want 302", rw.Code)
	}
	if cookies := rw.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("gate mode ip must set no cookie, got %v", cookies)
	}
	if !passes(client, testSolverIP) {
		t.Fatal("the IP that solved the captcha must pass without a cookie")
	}
	if passes(client, "203.0.113.6") {
		t.Fatal("another IP must not pass")
	}
	if replica := openTestIPGate(t, cfg, slog.Default(), "edge"); !passes(replica, testSolverIP) {
		t.Fatal("the solve must count on another replica")
	}
	entries := redis.Entries()
	if len(entries) != 1 {
		t.Fatalf("want one entry, got %v", entries)
	}
	for key := range entries {
		if redis.TTL(key) != "86400" {
			t.Fatalf("TTL %q, want the grace period", redis.TTL(key))
		}
		if strings.Contains(key, cfg.CaptchaSiteKey+":") || !strings.HasSuffix(key, ":"+testSolverIP) {
			t.Fatalf("unexpected key %q", key)
		}
	}
}

// TestIPGate_scopeIsTheWidget proves that captchas of one Redis share solves only for the same provider and site key.
func TestIPGate_scopeIsTheWidget(t *testing.T) {
	redis := connectiontest.NewRedis(t)
	cfg := testIPGateConfig(t, redis.Addr())
	solve(openTestIPGate(t, cfg, slog.Default(), "edge"))
	if !passes(openTestIPGate(t, cfg, slog.Default(), "other-middleware"), testSolverIP) {
		t.Fatal("a captcha of the same widget must share the solve")
	}
	otherWidget := *cfg
	otherWidget.CaptchaSiteKey = "other-site"
	if passes(openTestIPGate(t, &otherWidget, slog.Default(), "edge"), testSolverIP) {
		t.Fatal("a captcha with another site key must not share the solve")
	}
}

// TestIPGate_storedValue proves what a stored value is worth: the time of the solve, within the present grace period.
func TestIPGate_storedValue(t *testing.T) {
	redis := connectiontest.NewRedis(t)
	cfg := testIPGateConfig(t, redis.Addr())
	cfg.CaptchaGracePeriodSeconds = 60
	client := openTestIPGate(t, cfg, slog.Default(), "edge")
	now := time.Now()
	client.ipPasses.remember(testSolverIP, now)
	if !client.ipPasses.has(context.Background(), testSolverIP, now.Add(59*time.Second)) {
		t.Fatal("a solve must count within the grace period")
	}
	if client.ipPasses.has(context.Background(), testSolverIP, now.Add(62*time.Second)) {
		t.Fatal("a solve older than the grace period must not count")
	}
	if err := client.ipPasses.redis.Set(context.Background(), client.ipPasses.keyPrefix+testSolverIP, []byte("garbage"), 60); err != nil {
		t.Fatal(err)
	}
	if passes(client, testSolverIP) {
		t.Fatal("a value that is not a time must not count")
	}
}

// TestIPGate_redisFailureServesTheCaptcha proves an outage: nobody passes, a right answer still gets its
// redirect, one ERROR is logged, and after repeated failures Redis is not called.
func TestIPGate_redisFailureServesTheCaptcha(t *testing.T) {
	redis := connectiontest.NewRedis(t)
	log, sink := newTestLogSink(slog.LevelInfo)
	client := openTestIPGate(t, testIPGateConfig(t, redis.Addr()), log, "edge")
	solve(client)
	redis.SetFailing(true)
	for range admission.TripFailures {
		if passes(client, testSolverIP) {
			t.Fatal("no IP may pass while Redis cannot answer")
		}
	}
	callsAtTrip := redis.Commands()
	if passes(client, testSolverIP) || solve(client).Code != http.StatusFound {
		t.Fatal("while Redis is skipped nobody passes, and a right answer still redirects")
	}
	if calls := redis.Commands(); calls != callsAtTrip {
		t.Fatalf("the gate must skip Redis: %d calls after the trip", calls-callsAtTrip)
	}
	logs := sink.String()
	if strings.Count(logs, msgRedisUnavailable) != 1 || strings.Count(logs, msgRedisBackoffStarted) != 1 {
		t.Fatalf("want one unavailable and one backoff line:\n%s", logs)
	}
}

// TestIPGate_clientThatLeftIsNotAnOutage proves that a canceled request neither logs nor counts as a failure.
func TestIPGate_clientThatLeftIsNotAnOutage(t *testing.T) {
	redis := connectiontest.NewRedis(t)
	log, sink := newTestLogSink(slog.LevelInfo)
	client := openTestIPGate(t, testIPGateConfig(t, redis.Addr()), log, "edge")
	solve(client)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for range admission.TripFailures + 1 {
		answered := client.ipPasses.call(ctx, func(callCtx context.Context) error {
			cancel()
			return callCtx.Err()
		})
		if answered {
			t.Fatal("a canceled call has no answer")
		}
	}
	if !passes(client, testSolverIP) || strings.Contains(sink.String(), msgRedisUnavailable) {
		t.Fatalf("a client that left must not look like an outage:\n%s", sink.String())
	}
}

// TestIPGate_ignoresTheCookie proves the modes exclude each other: a valid gate cookie does not pass in mode
// ip, and mode cookie neither builds a Redis client nor keys on leftover captchaRedis* settings.
func TestIPGate_ignoresTheCookie(t *testing.T) {
	redis := connectiontest.NewRedis(t)
	cfg := testIPGateConfig(t, redis.Addr())
	cfg.CaptchaGateSecret = "gate-secret"
	client := openTestIPGate(t, cfg, slog.Default(), "edge")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: gateCookieName, Value: mintGateValue([]byte("gate-secret"), true, testSolverIP, time.Now())})
	if client.Check(testCaptchaRequest(req, testSolverIP)) || client.CheckCookie(testCaptchaRequest(req, testSolverIP)) {
		t.Fatal("gate mode ip must not read the cookie")
	}

	cookieMode := *cfg
	cookieMode.CaptchaGateMode = configuration.CaptchaGateModeCookie
	keyBefore := OwnershipKey(&cookieMode, "edge")
	cookieMode.CaptchaRedisHost = "elsewhere:6379"
	if OwnershipKey(&cookieMode, "edge") != keyBefore {
		t.Fatal("mode cookie must not key on captchaRedis* settings")
	}
	client = openTestIPGate(t, &cookieMode, slog.Default(), "edge")
	if client.ipPasses != nil || !client.Check(testCaptchaRequest(req, testSolverIP)) {
		t.Fatal("mode cookie must read the cookie and build no Redis client")
	}

	otherRedis := *cfg
	otherRedis.CaptchaRedisDatabase = strconv.Itoa(3)
	if OwnershipKey(cfg, "edge") == OwnershipKey(&otherRedis, "edge") {
		t.Fatal("mode ip must key on captchaRedis* settings")
	}
}
