//go:build realredis

package captcha

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/admission"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	simpleredis "github.com/david-garcia-garcia/traefik-middleware-utilities/simpleredis"
)

// TestMain waits for Dragonfly (or Redis) at REALREDIS_ADDR before the suite.
func TestMain(m *testing.M) {
	if err := waitRealRedis(realRedisAddr(), "", 20*time.Second); err != nil {
		fmt.Fprintf(os.Stderr, "realredis: %v\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// realRedisAuthPassword is the password of dragonfly-auth in tests/e2e/go/docker-compose.yml.
const realRedisAuthPassword = "e2e-redis-password"

// realRedisAddr is host:port. CI publishes Dragonfly on 127.0.0.1:6379.
func realRedisAddr() string {
	return envOr("REALREDIS_ADDR", "127.0.0.1:6379")
}

// realRedisAuthAddr is the server that requires realRedisAuthPassword. CI publishes it on 127.0.0.1:6380.
func realRedisAuthAddr() string {
	return envOr("REALREDIS_AUTH_ADDR", "127.0.0.1:6380")
}

// envOr is the trimmed value of the environment variable name, or fallback when it is empty.
func envOr(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

// waitRealRedis retries one GET with password (empty sends no AUTH) until the server answers or budget expires.
func waitRealRedis(addr, password string, budget time.Duration) error {
	redis, err := simpleredis.New(simpleredis.Config{Host: addr, Pass: password})
	if err != nil {
		return err
	}
	defer redis.Close()
	deadline := time.Now().Add(budget)
	for {
		_, err = redis.Get(context.Background(), ipPassKeyPrefix+"wait")
		if err == nil || simpleredis.IsMiss(err) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no Redis at %s: %w", addr, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// testRealRedisConfig is a gate mode ip captcha on the real server. Its site key is new on each run, so no
// other case or earlier run shares its entries.
func testRealRedisConfig(t *testing.T) *configuration.Config {
	t.Helper()
	cfg := testIPGateConfig(t, realRedisAddr())
	cfg.CaptchaSiteKey = fmt.Sprintf("%s-%d", t.Name(), time.Now().UnixNano())
	return cfg
}

// TestRealRedis_solvePassesTheIPOnEveryReplica proves the mode on a real server: the solve passes that IP
// only, also on another replica, and not for another widget.
func TestRealRedis_solvePassesTheIPOnEveryReplica(t *testing.T) {
	cfg := testRealRedisConfig(t)
	client := openTestIPGate(t, cfg, slog.Default(), "edge")
	if passes(client, testSolverIP) {
		t.Fatal("an IP that solved nothing must not pass")
	}
	if rw := solve(client); rw.Code != http.StatusFound || len(rw.Result().Cookies()) != 0 {
		t.Fatalf("solve: status %d, cookies %v; want 302 without cookies", rw.Code, rw.Result().Cookies())
	}
	if !passes(client, testSolverIP) || passes(client, "203.0.113.6") {
		t.Fatal("only the IP that solved the captcha must pass")
	}
	if !passes(openTestIPGate(t, cfg, slog.Default(), "edge"), testSolverIP) {
		t.Fatal("the solve must count on another replica")
	}
	otherWidget := *cfg
	otherWidget.CaptchaSiteKey += "-other"
	if passes(openTestIPGate(t, &otherWidget, slog.Default(), "edge"), testSolverIP) {
		t.Fatal("a captcha with another site key must not share the solve")
	}
}

// TestRealRedis_entryExpires proves that the server drops the entry after the grace period.
func TestRealRedis_entryExpires(t *testing.T) {
	cfg := testRealRedisConfig(t)
	cfg.CaptchaGracePeriodSeconds = 2
	client := openTestIPGate(t, cfg, slog.Default(), "edge")
	solve(client)
	key := client.ipPasses.keyPrefix + testSolverIP
	if _, err := client.ipPasses.redis.Get(context.Background(), key); err != nil {
		t.Fatalf("the solve must be stored: %v", err)
	}
	for deadline := time.Now().Add(6 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		_, err := client.ipPasses.redis.Get(context.Background(), key)
		if simpleredis.IsMiss(err) {
			break
		}
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("the entry must expire, last error %v", err)
		}
	}
	if passes(client, testSolverIP) {
		t.Fatal("an expired solve must not pass")
	}
}

// TestRealRedis_databaseIsolates proves that captchaRedisDatabase selects the database.
func TestRealRedis_databaseIsolates(t *testing.T) {
	cfg := testRealRedisConfig(t)
	cfg.CaptchaRedisDatabase = "1"
	solve(openTestIPGate(t, cfg, slog.Default(), "edge"))
	if !passes(openTestIPGate(t, cfg, slog.Default(), "edge"), testSolverIP) {
		t.Fatal("the solve must be in its database")
	}
	otherDatabase := *cfg
	otherDatabase.CaptchaRedisDatabase = "2"
	if passes(openTestIPGate(t, &otherDatabase, slog.Default(), "edge"), testSolverIP) {
		t.Fatal("another database must not have the solve")
	}
}

// TestRealRedis_unreachableAppliesTheActions proves a refused connection: the failure action, then the backoff
// action once the gate trips.
func TestRealRedis_unreachableAppliesTheActions(t *testing.T) {
	cfg := testRealRedisConfig(t)
	cfg.CaptchaRedisHost = "127.0.0.1:1"
	cfg.CaptchaRedisFailureAction = configuration.FailureActionBan
	cfg.CaptchaRedisBackOffAction = configuration.FailureActionPassthrough
	client := openTestIPGate(t, cfg, slog.Default(), "edge")
	for range admission.TripFailures {
		if got := client.ipPasses.check(context.Background(), testSolverIP, time.Now()); got != (GateCheck{OutageAction: "ban"}) {
			t.Fatalf("before the trip: %+v", got)
		}
	}
	if got := client.ipPasses.check(context.Background(), testSolverIP, time.Now()); got != (GateCheck{OutageAction: "passthrough", BackingOff: true}) {
		t.Fatalf("after the trip: %+v", got)
	}
}

// TestRealRedis_yaegiSolveThenPass runs the solve inside the interpreter Traefik uses, against the real server.
func TestRealRedis_yaegiSolveThenPass(t *testing.T) {
	runYaegiIPGateSolve(t, testRealRedisConfig(t))
}

// TestRealRedis_password proves captchaRedisPassword on a server that requires one: the right password
// stores the solve; a wrong one gets the failure action on every request, without a backoff, and stays out of
// the log.
func TestRealRedis_password(t *testing.T) {
	if err := waitRealRedis(realRedisAuthAddr(), realRedisAuthPassword, 20*time.Second); err != nil {
		t.Fatal(err)
	}
	cfg := testRealRedisConfig(t)
	cfg.CaptchaRedisHost = realRedisAuthAddr()
	cfg.CaptchaRedisPassword = realRedisAuthPassword
	client := openTestIPGate(t, cfg, slog.Default(), "edge")
	solve(client)
	if !passes(client, testSolverIP) {
		t.Fatal("the right password must store the solve")
	}
	wrong := *cfg
	wrong.CaptchaRedisPassword = "wrong-secret"
	log, sink := newTestLogSink(slog.LevelInfo)
	client = openTestIPGate(t, &wrong, log, "edge")
	for range admission.TripFailures + 2 {
		if got := client.ipPasses.check(context.Background(), testSolverIP, time.Now()); got != (GateCheck{OutageAction: "captcha"}) {
			t.Fatalf("a wrong password: %+v, want the failure action without a backoff", got)
		}
	}
	if logs := sink.String(); !strings.Contains(logs, msgRedisUnavailable) || strings.Contains(logs, "wrong-secret") {
		t.Fatalf("want the failure without the password:\n%s", logs)
	}
}
