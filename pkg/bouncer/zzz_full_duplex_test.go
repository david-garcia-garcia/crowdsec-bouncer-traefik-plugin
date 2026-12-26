package bouncer

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/modsecurity"
)

// fullDuplexTestLogMessage is the debug line ServeHTTP logs when the response cannot run full duplex.
const fullDuplexTestLogMessage = `"msg":"ServeHTTP:enableFullDuplex"`

// fourByteLimitAppsec is an AppSec client with appsecBodyLimit 4 that allows every request.
func fourByteLimitAppsec(t *testing.T) *appsec.Client {
	t.Helper()
	srv := connectiontest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"action":"allow"}`))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := configuration.New()
	cfg.AppsecEnabled = true
	cfg.AppsecHost = u.Host
	cfg.AppsecScheme = "http"
	cfg.AppsecBodyLimit = 4
	client, err := appsec.New(cfg, logger.New("ERROR"), "test", "n", "k")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

// hundredByteLimitModsec is a ModSec client with modsecBodyLimit 100 whose sidecar allows every request.
func hundredByteLimitModsec(t *testing.T) *modsecurity.Client {
	t.Helper()
	sidecar := connectiontest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	t.Cleanup(sidecar.Close)
	cfg := configuration.New()
	cfg.ModsecEnabled = true
	cfg.ModsecURL = sidecar.URL
	cfg.ModsecBodyLimit = 100
	client, err := modsecurity.New(cfg, slog.Default(), "test", "n", "k")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

// TestServeHTTP_fullDuplexForUnreadClientBody proves ServeHTTP asks for full duplex only when the body
// still ends in the unread client body at next, and that a writer without full duplex (the recorder)
// logs that at debug and still reaches next with every byte.
func TestServeHTTP_fullDuplexForUnreadClientBody(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		modsec  bool
		wantLog bool
	}{
		{name: "appsec truncated, no later read", body: "0123456789", wantLog: true},
		{name: "appsec buffered whole", body: "0123", wantLog: false},
		{name: "appsec truncated, modsec read the rest", body: "0123456789", modsec: true, wantLog: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := testModsecBouncer(t, "", nil)
			bindTestAppSec(b, fourByteLimitAppsec(t))
			if tc.modsec {
				bindTestModSec(b, hundredByteLimitModsec(t))
			}
			log, sink := newTestLogSink(slog.LevelDebug)
			b.log = log
			var nextCalls atomic.Int32
			var atNext string
			b.next = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				nextCalls.Add(1)
				got, _ := io.ReadAll(r.Body)
				atNext = string(got)
			})
			req := testModsecRequest("/upload")
			req.Method = http.MethodPost
			req.Body = io.NopCloser(strings.NewReader(tc.body))
			req.ContentLength = int64(len(tc.body))

			b.ServeHTTP(httptest.NewRecorder(), req)

			if nextCalls.Load() != 1 || atNext != tc.body {
				t.Fatalf("next calls=%d read %q, want one call reading %q", nextCalls.Load(), atNext, tc.body)
			}
			logged := sink.String()
			if got := strings.Contains(logged, fullDuplexTestLogMessage); got != tc.wantLog {
				t.Fatalf("full duplex debug line logged=%v, want %v\n%s", got, tc.wantLog, logged)
			}
			if tc.wantLog {
				for _, attr := range []string{`"level":"DEBUG"`, `"ip":"203.0.113.40"`, `"error":`} {
					if !strings.Contains(logged, attr) {
						t.Fatalf("full duplex debug line missing %s\n%s", attr, logged)
					}
				}
			}
		})
	}
}
