package crowdsec_bouncer_traefik_plugin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

// TestServeHTTP_ForwardedFieldLinesStreamBan proves that a banned client in the second
// X-Forwarded-For field line, added by a trusted proxy after a client-forged first line,
// is found and blocked. A single-line ban and an unbanned second-line client are controls.
func TestServeHTTP_ForwardedFieldLinesStreamBan(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "stream") {
			_ = json.NewEncoder(w).Encode(map[string][]lapi.Decision{
				"new": {
					{ID: 1, Origin: "crowdsec", Type: "ban", Scope: "Ip", Value: "203.0.113.10", Duration: "1h"},
				},
				"deleted": {},
			})
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(func() { srv.Close() })
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	// cfgStreamAt trusts 127.0.0.1/32 as a forwarding proxy and reads X-Forwarded-For.
	cfg := cfgStreamAt(parsed.Host, 1)
	cfg.LogLevel = "ERROR"
	cfg.BouncerRemediationHeadersCustomName = "X-Remediation"
	handler, err := New(context.Background(), testNextOK(), cfg, "forwarded-field-lines-stream")
	if err != nil {
		t.Fatal(err)
	}
	lapiClient := testRoute(t, handler).LapiClient()
	waitFor(t, 10*time.Second, func() bool { return lapiClient.StreamFetches() >= 2 && lapiClient.StreamHealthy() })

	cases := []struct {
		name    string
		lines   []string
		wantBan bool
	}{
		{name: "banned client in the second line", lines: []string{"198.51.100.66", "203.0.113.10"}, wantBan: true},
		{name: "control: banned client in a single line", lines: []string{"198.51.100.66, 203.0.113.10"}, wantBan: true},
		{name: "control: unbanned client in the second line", lines: []string{"203.0.113.10", "198.51.100.77"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://example.com/foo", nil)
			req.RemoteAddr = "127.0.0.1:9"
			for _, line := range tc.lines {
				req.Header.Add("X-Forwarded-For", line)
			}
			if got := len(req.Header.Values("X-Forwarded-For")); got != len(tc.lines) {
				t.Fatalf("request has %d X-Forwarded-For lines, want %d", got, len(tc.lines))
			}
			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, req)
			remediation := testVerdict(rw.Header().Get("X-Remediation"))
			if tc.wantBan {
				if rw.Code != http.StatusForbidden || !strings.HasPrefix(remediation, "a=ban,r=lapi") {
					t.Fatalf("status=%d X-Remediation=%q, want 403 a=ban,r=lapi", rw.Code, remediation)
				}
				return
			}
			if rw.Code != http.StatusOK || rw.Body.String() != "OK" {
				t.Fatalf("status=%d body=%q X-Remediation=%q, want origin OK", rw.Code, rw.Body.String(), remediation)
			}
		})
	}
}
