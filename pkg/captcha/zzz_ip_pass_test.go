package captcha

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/admission"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
	simpleredis "github.com/david-garcia-garcia/traefik-middleware-utilities/simpleredis"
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
	return client.Check(testCaptchaRequest(httptest.NewRequest(http.MethodGet, "/", nil), remoteIP)).Passed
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
	if !client.ipPasses.check(context.Background(), testSolverIP, now.Add(59*time.Second)).Passed {
		t.Fatal("a solve must count within the grace period")
	}
	if client.ipPasses.check(context.Background(), testSolverIP, now.Add(62*time.Second)).Passed {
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
	callsAtTrip := len(redis.Commands())
	if passes(client, testSolverIP) || solve(client).Code != http.StatusFound {
		t.Fatal("while Redis is skipped nobody passes, and a right answer still redirects")
	}
	if calls := len(redis.Commands()); calls != callsAtTrip {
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
		outcome := client.ipPasses.runRedisCommand(ctx, func(callCtx context.Context) error {
			cancel()
			return callCtx.Err()
		})
		if outcome != redisClientLeft {
			t.Fatalf("a canceled call: outcome %d", outcome)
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
	if client.Check(testCaptchaRequest(req, testSolverIP)).Passed || client.CheckCookie(testCaptchaRequest(req, testSolverIP)) {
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
	if client.ipPasses != nil || !client.Check(testCaptchaRequest(req, testSolverIP)).Passed {
		t.Fatal("mode cookie must read the cookie and build no Redis client")
	}

	otherRedis := *cfg
	otherRedis.CaptchaRedisDatabase = strconv.Itoa(3)
	if OwnershipKey(cfg, "edge") == OwnershipKey(&otherRedis, "edge") {
		t.Fatal("mode ip must key on captchaRedis* settings")
	}
	otherSecret := *cfg
	otherSecret.CaptchaGateSecret = "other-secret"
	otherSecret.CaptchaGateBindIP = !cfg.CaptchaGateBindIP
	if OwnershipKey(cfg, "edge") != OwnershipKey(&otherSecret, "edge") {
		t.Fatal("mode ip must not key on the cookie settings")
	}
}

// TestIPGate_silentRedisIsBounded proves that a Redis that accepts and never answers holds a request for the
// budget only, both on the check and on the solve.
func TestIPGate_silentRedisIsBounded(t *testing.T) {
	redis := connectiontest.NewRedis(t)
	client := openTestIPGate(t, testIPGateConfig(t, redis.Addr()), slog.Default(), "edge")
	redis.SetSilent()
	const bound = 2 * ipPassBudget
	started := time.Now()
	if passes(client, testSolverIP) || time.Since(started) > bound {
		t.Fatalf("a check must fail within %v, took %v", bound, time.Since(started))
	}
	started = time.Now()
	if code := solve(client).Code; code != http.StatusFound || time.Since(started) > bound {
		t.Fatalf("a solve must answer 302 within %v, got %d in %v", bound, code, time.Since(started))
	}
}

// TestIPGate_connectsWithTheSettings proves that the password and the database reach Redis before the first
// lookup, and that Close releases the connection.
func TestIPGate_connectsWithTheSettings(t *testing.T) {
	redis := connectiontest.NewRedis(t)
	cfg := testIPGateConfig(t, redis.Addr())
	cfg.CaptchaRedisPassword = "redis-password"
	cfg.CaptchaRedisDatabase = "3"
	client := openTestIPGate(t, cfg, slog.Default(), "edge")
	passes(client, testSolverIP)
	commands := redis.Commands()
	if len(commands) != 3 || !slices.Equal(commands[:2], []string{"AUTH redis-password", "SELECT 3"}) || !strings.HasPrefix(commands[2], "GET ") {
		t.Fatalf("got commands %q", commands)
	}
	client.Close()
	for deadline := time.Now().Add(2 * time.Second); redis.OpenConnections() != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("Close must release the Redis connection")
		}
	}
}

// TestIPGate_solveOutlivesTheRequest proves that a visitor who leaves after the provider accepted keeps the pass.
func TestIPGate_solveOutlivesTheRequest(t *testing.T) {
	client := openTestIPGate(t, testIPGateConfig(t, connectiontest.NewRedis(t).Addr()), slog.Default(), "edge")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	client.rememberSolve(httptest.NewRecorder(), testCaptchaRequest(httptest.NewRequest(http.MethodPost, "/", nil).WithContext(ctx), testSolverIP))
	if !passes(client, testSolverIP) {
		t.Fatal("the solve must be stored although the visitor left")
	}
}

// TestIPGate_busyPoolIsNotAnOutage proves that waits for a free connection do not start a backoff, which would
// challenge every solved IP while Redis is healthy.
func TestIPGate_busyPoolIsNotAnOutage(t *testing.T) {
	client := openTestIPGate(t, testIPGateConfig(t, connectiontest.NewRedis(t).Addr()), slog.Default(), "edge")
	solve(client)
	for range admission.TripFailures + 1 {
		if client.ipPasses.runRedisCommand(context.Background(), func(context.Context) error { return simpleredis.ErrPoolWait }) != redisFailed {
			t.Fatal("a command without a connection has no answer")
		}
	}
	if !passes(client, testSolverIP) {
		t.Fatal("a solved IP must still pass after waits for a connection")
	}
}

// TestIPGate_passwordStaysOutOfTheLog proves that a reply that repeats the AUTH arguments is logged without them.
func TestIPGate_passwordStaysOutOfTheLog(t *testing.T) {
	log, sink := newTestLogSink(slog.LevelInfo)
	cfg := testIPGateConfig(t, connectiontest.NewRedis(t).Addr())
	cfg.CaptchaRedisPassword = "redis-password"
	client := openTestIPGate(t, cfg, log, "edge")
	client.ipPasses.runRedisCommand(context.Background(), func(context.Context) error {
		return errors.New("ERR unknown command 'AUTH', with args beginning with: 'redis-password'")
	})
	if logs := sink.String(); !strings.Contains(logs, "unknown command") || strings.Contains(logs, "redis-password") {
		t.Fatalf("want the reply without the password:\n%s", logs)
	}
}

// TestIPGate_outageActions proves which configured action an outage reports: the failure action while Redis is
// called, the backoff action while it is skipped, and captcha when both are empty. A gate that is off never skips.
func TestIPGate_outageActions(t *testing.T) {
	for _, testCase := range []struct {
		name, failure, backOff string
		periodSecs             int64
		wantFailure            GateCheck
		wantAfterTrip          GateCheck
		wantWarn               string
	}{
		{"defaults", "", "", 10, GateCheck{OutageAction: "captcha"}, GateCheck{OutageAction: "captcha", BackingOff: true}, ""},
		{"laxer backoff", "ban", "passthrough", 10, GateCheck{OutageAction: "ban"}, GateCheck{OutageAction: "passthrough", BackingOff: true}, msgBackOffLaxerThanFailure},
		{"stricter backoff", "passthrough", "captcha", 10, GateCheck{OutageAction: "passthrough"}, GateCheck{OutageAction: "captcha", BackingOff: true}, msgBackOffStricterThanFailure},
		{"gate off", "ban", "passthrough", 0, GateCheck{OutageAction: "ban"}, GateCheck{OutageAction: "ban"}, ""},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			redis := connectiontest.NewRedis(t)
			cfg := testIPGateConfig(t, redis.Addr())
			cfg.CaptchaRedisFailureAction = testCase.failure
			cfg.CaptchaRedisBackOffAction = testCase.backOff
			cfg.CaptchaRedisUnhealthyBackOffPeriodSecs = testCase.periodSecs
			log, sink := newTestLogSink(slog.LevelInfo)
			client := openTestIPGate(t, cfg, log, "edge")
			visit := testCaptchaRequest(httptest.NewRequest(http.MethodGet, "/", nil), testSolverIP)
			if got := client.Check(visit); got != (GateCheck{}) {
				t.Fatalf("a healthy Redis without a pass: %+v", got)
			}
			redis.SetFailing(true)
			if got := client.Check(visit); got != testCase.wantFailure {
				t.Fatalf("first failure: %+v, want %+v", got, testCase.wantFailure)
			}
			for range admission.TripFailures {
				client.Check(visit)
			}
			if got := client.Check(visit); got != testCase.wantAfterTrip {
				t.Fatalf("after repeated failures: %+v, want %+v", got, testCase.wantAfterTrip)
			}
			logs := sink.String()
			if got := strings.Contains(logs, "than failure action"); got != (testCase.wantWarn != "") || !strings.Contains(logs, testCase.wantWarn) {
				t.Fatalf("want WARN %q:\n%s", testCase.wantWarn, logs)
			}
		})
	}
}

// TestIPGate_rejectedPasswordKeepsTheFailureAction proves that a wrong password does not start a backoff.
func TestIPGate_rejectedPasswordKeepsTheFailureAction(t *testing.T) {
	client := openTestIPGate(t, testIPGateConfig(t, connectiontest.NewRedis(t).Addr()), slog.Default(), "edge")
	for range admission.TripFailures + 1 {
		if got := client.ipPasses.runRedisCommand(context.Background(), func(context.Context) error { return simpleredis.ErrNoAuth }); got != redisFailed {
			t.Fatalf("outcome %d, want redisFailed", got)
		}
	}
}
