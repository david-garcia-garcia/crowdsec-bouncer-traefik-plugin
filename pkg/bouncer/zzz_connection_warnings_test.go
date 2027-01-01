package bouncer

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/modsecurity"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

// newTestConnectionSubscriber builds router app-a through New, subscribed to LAPI and ModSec instance shared,
// logging to log, with no client yet.
func newTestConnectionSubscriber(t *testing.T, log *slog.Logger) *Bouncer {
	t.Helper()
	cfg := configuration.New()
	cfg.BouncerEnabled = true
	cfg.LapiInstanceName = "shared"
	cfg.ModsecInstanceName = "shared"
	b, err := New(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), "app-a", cfg, trustedIPCheckers(t, cfg), Subscriptions{LAPI: true, ModSec: true}, log)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// newTestModSecClient is a ModSec client with its own incarnation, closed when the test ends.
func newTestModSecClient(t *testing.T) *modsecurity.Client {
	t.Helper()
	cfg := configuration.New()
	cfg.ModsecURL = "http://127.0.0.1:1"
	client, err := modsecurity.New(cfg, logger.New("ERROR"), "test", "modsec-owner", "modsec-owner")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

// newTestLAPIClient is an in-memory LAPI client with its own incarnation.
func newTestLAPIClient() *lapi.Client {
	client, _ := lapi.NewTestClient(logger.New("ERROR"))
	return client
}

// assertConnectionLines checks that sink holds wantWarn connection-unavailable WARN lines and wantInfo
// connection-available INFO lines naming router app-a, leg, and instance shared.
func assertConnectionLines(t *testing.T, sink *syncLogSink, step, leg string, wantWarn, wantInfo int) {
	t.Helper()
	logged := sink.String()
	attrs := []string{`"traefikName":"app-a"`, `"leg":"` + leg + `"`, `"instanceName":"shared"`}
	if got := countLogLines(logged, append([]string{`"level":"WARN"`, `"msg":"` + msgConnectionUnavailable + `"`}, attrs...)...); got != wantWarn {
		t.Fatalf("%s: %s WARN %q lines=%d want %d: %s", step, leg, msgConnectionUnavailable, got, wantWarn, logged)
	}
	if got := countLogLines(logged, append([]string{`"level":"INFO"`, `"msg":"` + msgConnectionAvailable + `"`}, attrs...)...); got != wantInfo {
		t.Fatalf("%s: %s INFO %q lines=%d want %d: %s", step, leg, msgConnectionAvailable, got, wantInfo, logged)
	}
}

// TestConnection_unavailableLogsOnTransitions proves a LAPI subscriber logs one WARN when its connection is not
// published and one INFO when a client binds again, never per request, while every request still gets the LAPI
// failure action (ban by default). The empty first delivery is the Yaegi order: a router built before its owner,
// or one naming an instance no middleware shares, warns at once.
func TestConnection_unavailableLogsOnTransitions(t *testing.T) {
	log, sink := newTestLogSink(slog.LevelInfo)
	b := newTestConnectionSubscriber(t, log)
	empty := reclaim.Published{Value: (*lapi.Client)(nil)}

	// No connection: one WARN however often the empty value is delivered or requests arrive; requests are banned.
	b.ReceiveLAPI(empty)
	b.ReceiveLAPI(empty)
	for range 3 {
		rw := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "198.51.100.30:1234"
		b.ServeHTTP(rw, req)
		if rw.Code != http.StatusForbidden {
			t.Fatalf("no connection: status %d, want the LAPI failure action's 403", rw.Code)
		}
	}
	assertConnectionLines(t, sink, "no connection", "lapi", 1, 0)

	// The connection arrives: one INFO naming its incarnation; the same client again and a replace log nothing.
	first := newTestLAPIClient()
	b.ReceiveLAPI(reclaim.Published{Value: first})
	b.ReceiveLAPI(reclaim.Published{Value: first})
	b.ReceiveLAPI(reclaim.Published{Value: newTestLAPIClient()})
	assertConnectionLines(t, sink, "bound", "lapi", 1, 1)
	if got := countLogLines(sink.String(), `"msg":"`+msgConnectionAvailable+`"`, `"incarnation":"`+first.Incarnation()+`"`); got != 1 {
		t.Fatalf("INFO %q with incarnation %s lines=%d want 1: %s", msgConnectionAvailable, first.Incarnation(), got, sink.String())
	}

	// The owner goes away and comes back: one more WARN and one more INFO.
	b.ReceiveLAPI(empty)
	b.ReceiveLAPI(reclaim.Published{Value: newTestLAPIClient()})
	assertConnectionLines(t, sink, "second outage", "lapi", 2, 2)

	// The rate-limit lines are the rate-limit leg's alone.
	if got := countLogLines(sink.String(), `"msg":"`+msgRateLimitOwnerUnavailable+`"`); got != 0 {
		t.Fatalf("LAPI outage logged %d rate-limit owner lines, want 0: %s", got, sink.String())
	}
}

// TestConnection_eachLegLogsItsOwnLines proves a router that misses two connections logs one WARN per leg, and each
// leg's INFO comes from its own bind.
func TestConnection_eachLegLogsItsOwnLines(t *testing.T) {
	log, sink := newTestLogSink(slog.LevelInfo)
	b := newTestConnectionSubscriber(t, log)
	b.ReceiveLAPI(reclaim.Published{Value: (*lapi.Client)(nil)})
	b.ReceiveModSec(reclaim.Published{Value: (*modsecurity.Client)(nil)})
	assertConnectionLines(t, sink, "no connections", "lapi", 1, 0)
	assertConnectionLines(t, sink, "no connections", "modsec", 1, 0)

	b.ReceiveLAPI(reclaim.Published{Value: newTestLAPIClient()})
	assertConnectionLines(t, sink, "lapi bound", "lapi", 1, 1)
	assertConnectionLines(t, sink, "lapi bound", "modsec", 1, 0)

	b.ReceiveModSec(reclaim.Published{Value: newTestModSecClient(t)})
	assertConnectionLines(t, sink, "modsec bound", "modsec", 1, 1)
}
