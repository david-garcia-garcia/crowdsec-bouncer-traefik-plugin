package bouncer

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

func TestServeHTTP_DisabledSkipsBan(t *testing.T) {
	b, _, passed := testForcedDecisionBouncer(t, nil, nil, nil, true)
	b.enabled = false
	rw := httptest.NewRecorder()
	b.ServeHTTP(rw, testForcedDecisionRequest(""))
	if !*passed {
		t.Fatal("disabled bouncer must call next")
	}
	if rw.Code != http.StatusOK {
		t.Fatalf("disabled status = %d, want 200", rw.Code)
	}
}

func TestServeHTTP_UnboundLAPIUsesFailureAction(t *testing.T) {
	t.Run("ban", func(t *testing.T) {
		b, _, passed := testForcedDecisionBouncer(t, nil, nil, nil, false)
		bindTestLAPI(b, nil)
		b.lapiLeg.subscribed = true
		b.lapiFailureAction = configuration.FailureActionBan
		b.remediationCustomHeader = "X-Remediation"
		rw := httptest.NewRecorder()
		b.ServeHTTP(rw, testForcedDecisionRequest(""))
		if *passed || rw.Code != http.StatusForbidden {
			t.Fatalf("unbound LAPI ban passed=%v status=%d", *passed, rw.Code)
		}
		if got := testVerdict(rw.Header().Get("X-Remediation")); got != "a=ban,r=lapi-failure" {
			t.Fatalf("remediation %q want a=ban,r=lapi-failure", got)
		}
	})
	t.Run("passthrough", func(t *testing.T) {
		b, _, passed := testForcedDecisionBouncer(t, nil, nil, nil, false)
		bindTestLAPI(b, nil)
		b.lapiLeg.subscribed = true
		b.lapiFailureAction = configuration.FailureActionPassthrough
		rw := httptest.NewRecorder()
		b.ServeHTTP(rw, testForcedDecisionRequest(""))
		if !*passed || rw.Code != http.StatusOK {
			t.Fatalf("unbound LAPI passthrough passed=%v status=%d", *passed, rw.Code)
		}
	})
}

func TestServeHTTP_StreamUnhealthyUsesFailureAction(t *testing.T) {
	t.Run("ban", func(t *testing.T) {
		b, client, passed := testForcedDecisionBouncer(t, nil, nil, nil, false)
		client.SetStreamHealthyForTest(false)
		b.lapiFailureAction = configuration.FailureActionBan
		b.remediationCustomHeader = "X-Remediation"
		rw := httptest.NewRecorder()
		b.ServeHTTP(rw, testForcedDecisionRequest(""))
		if *passed || rw.Code != http.StatusForbidden {
			t.Fatalf("unhealthy stream ban passed=%v status=%d", *passed, rw.Code)
		}
		if got := testVerdict(rw.Header().Get("X-Remediation")); got != "a=ban,r=stream-unhealthy" {
			t.Fatalf("remediation %q want a=ban,r=stream-unhealthy", got)
		}
	})
	t.Run("passthrough", func(t *testing.T) {
		b, client, passed := testForcedDecisionBouncer(t, nil, nil, nil, false)
		client.SetStreamHealthyForTest(false)
		b.lapiFailureAction = configuration.FailureActionPassthrough
		rw := httptest.NewRecorder()
		b.ServeHTTP(rw, testForcedDecisionRequest(""))
		if !*passed || rw.Code != http.StatusOK {
			t.Fatalf("unhealthy stream passthrough passed=%v status=%d", *passed, rw.Code)
		}
	})
}

func TestServeHTTP_BadRemoteAddrRejects(t *testing.T) {
	b, _, passed := testForcedDecisionBouncer(t, nil, nil, nil, false)
	b.remediationCustomHeader = "X-Remediation"
	req := testForcedDecisionRequest("")
	req.RemoteAddr = "not-a-socket"
	rw := httptest.NewRecorder()
	b.ServeHTTP(rw, req)
	if *passed || rw.Code != http.StatusBadGateway {
		t.Fatalf("bad RemoteAddr passed=%v status=%d body=%q", *passed, rw.Code, rw.Body.String())
	}
	if strings.Contains(rw.Body.String(), "banned") {
		t.Fatalf("body = %q, unusable RemoteAddr must not use the ban page", rw.Body.String())
	}
	if got := testVerdict(rw.Header().Get("X-Remediation")); got != "a=error,r=client-address" {
		t.Fatalf("remediation %q want a=error,r=client-address", got)
	}
	if !strings.Contains(rw.Body.String(), "Bad Gateway") {
		t.Fatalf("body = %q, want Bad Gateway", rw.Body.String())
	}
}

func TestServeHTTP_UnparseableClientIPRejects(t *testing.T) {
	b, _, passed := testForcedDecisionBouncer(t, nil, nil, nil, false)
	b.remediationCustomHeader = "X-Remediation"
	req := testForcedDecisionRequest("")
	req.Header.Set("X-Forwarded-For", "not-an-ip")
	rw := httptest.NewRecorder()
	b.ServeHTTP(rw, req)
	if *passed || rw.Code != http.StatusBadGateway {
		t.Fatalf("unparseable client passed=%v status=%d body=%q", *passed, rw.Code, rw.Body.String())
	}
	if strings.Contains(rw.Body.String(), "banned") {
		t.Fatalf("body = %q, unparseable client must not use the ban page", rw.Body.String())
	}
	if got := testVerdict(rw.Header().Get("X-Remediation")); got != "a=error,r=client-address" {
		t.Fatalf("remediation %q want a=error,r=client-address", got)
	}
	if !strings.Contains(rw.Body.String(), "Bad Gateway") {
		t.Fatalf("body = %q, want Bad Gateway", rw.Body.String())
	}
}

// newReceiveLAPIBouncer is a route that subscribes to LAPI and has not received a client yet, so
// ReceiveLAPI runs its own bind hook.
func newReceiveLAPIBouncer(log *slog.Logger) (*Bouncer, *lapi.Client) {
	client, _ := lapi.NewTestClient(log)
	b := &Bouncer{name: "edge", log: log}
	b.lapiLeg.subscribed = true
	b.lapiLeg.leg = "lapi"
	return b, client
}

func TestReceiveLAPI_WarnsWhenHeaderScopeIsNotPolled(t *testing.T) {
	log, sink := newTestLogSink(slog.LevelWarn)
	b, client := newReceiveLAPIBouncer(log)
	b.decisionScopeHeaders = map[string]string{decisionscope.ScopeCountry: "CF-IPCountry"}
	b.ReceiveLAPI(reclaim.Published{Value: client})
	b.ReceiveLAPI(reclaim.Published{Value: client})
	logged := sink.String()
	if strings.Count(logged, "crowdsec bouncer stream scopes missing") != 1 {
		t.Fatalf("want one missing-scope WARN, got %s", logged)
	}
	if !strings.Contains(logged, "Country") {
		t.Fatalf("WARN must name Country, got %s", logged)
	}
}

// TestReceiveLAPI_QuietInLiveAndNone proves live and none, which ask LAPI for each header scope per request,
// do not warn that the stream lacks those scopes.
func TestReceiveLAPI_QuietInLiveAndNone(t *testing.T) {
	for _, mode := range []string{configuration.LiveMode, configuration.NoneMode} {
		log, sink := newTestLogSink(slog.LevelWarn)
		b, client := newReceiveLAPIBouncer(log)
		client.SetCrowdsecModeForTest(mode)
		b.decisionScopeHeaders = map[string]string{decisionscope.ScopeCountry: "CF-IPCountry"}
		b.ReceiveLAPI(reclaim.Published{Value: client})
		if strings.Contains(sink.String(), "stream scopes missing") {
			t.Fatalf("%s must not warn about stream scopes, got %s", mode, sink.String())
		}
	}
}

// TestReceiveLAPI_WarnCarriesTraefikNameOnce proves the WARN does not repeat the traefikName key the
// route logger already carries: some JSON parsers reject or collapse duplicate keys.
func TestReceiveLAPI_WarnCarriesTraefikNameOnce(t *testing.T) {
	log, sink := newTestLogSink(slog.LevelWarn)
	b, client := newReceiveLAPIBouncer(log.With("traefikName", "edge"))
	b.decisionScopeHeaders = map[string]string{decisionscope.ScopeCountry: "CF-IPCountry"}
	b.ReceiveLAPI(reclaim.Published{Value: client})
	if got := strings.Count(sink.String(), "traefikName"); got != 1 {
		t.Fatalf("want traefikName once, got %d in %s", got, sink.String())
	}
}

func TestReceiveLAPI_QuietWhenNoHeaderScopes(t *testing.T) {
	log, sink := newTestLogSink(slog.LevelWarn)
	b, client := newReceiveLAPIBouncer(log)
	b.ReceiveLAPI(reclaim.Published{Value: client})
	if strings.Contains(sink.String(), "stream scopes missing") {
		t.Fatalf("no header scopes must not warn, got %s", sink.String())
	}
}

func TestHandleNextServeHTTP_UnpublishedAppSecUsesFailureAction(t *testing.T) {
	newBouncer := func(action string) (*Bouncer, *bool) {
		passed := false
		b := &Bouncer{
			appsecLeg:             legBinding{subscribed: true},
			appsecFailureAction:   action,
			remediationStatusCode: http.StatusForbidden,
			log:                   logger.New("ERROR"),
			next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				passed = true
			}),
		}
		return b, &passed
	}
	req := testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil), "192.0.2.10")

	t.Run("passthrough", func(t *testing.T) {
		b, passed := newBouncer(configuration.FailureActionPassthrough)
		continueAfterLAPIForTest(b, httptest.NewRecorder(), req)
		if !*passed {
			t.Fatal("unpublished AppSec passthrough must call next")
		}
	})
	t.Run("ban", func(t *testing.T) {
		b, passed := newBouncer(configuration.FailureActionBan)
		rw := httptest.NewRecorder()
		continueAfterLAPIForTest(b, rw, req)
		if *passed || rw.Code != http.StatusForbidden {
			t.Fatalf("unpublished AppSec ban passed=%v status=%d", *passed, rw.Code)
		}
	})
	t.Run("captcha", func(t *testing.T) {
		b, passed := newBouncer(configuration.FailureActionCaptcha)
		rw := httptest.NewRecorder()
		continueAfterLAPIForTest(b, rw, req)
		if *passed || rw.Code != http.StatusForbidden {
			t.Fatalf("unpublished AppSec captcha passed=%v status=%d", *passed, rw.Code)
		}
	})
}
