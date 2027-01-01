package bouncer

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	configuration "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
)

// newBouncerWithBanPath builds a bouncer with banPath and returns it with the captured log.
func newBouncerWithBanPath(t *testing.T, banPath string) (*Bouncer, string) {
	t.Helper()
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	log, sink := newTestLogSink(slog.LevelWarn)
	cfg := configuration.New()
	cfg.BouncerBanFilePath = banPath
	b, err := New(next, "test", cfg, trustedIPCheckers(t, cfg), Subscriptions{}, log)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return b, sink.String()
}

// assertBanServesEmptyBody proves a ban without a template is the status code with no body.
func assertBanServesEmptyBody(t *testing.T, b *Bouncer) {
	t.Helper()
	rw := httptest.NewRecorder()
	b.handleBanServeHTTP(rw, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/", nil), "192.0.2.1"), nil, "TEST", headerReasonLAPI, "")
	if rw.Code != http.StatusForbidden {
		t.Fatalf("status = %d", rw.Code)
	}
	if rw.Body.Len() != 0 {
		t.Fatalf("want empty ban body, got %q", rw.Body.String())
	}
}

// TestNew_banTemplateEmptyWarnsAndServesEmptyBody proves an empty bouncerBanFilePath is a choice:
// one WARN with reason empty, and a ban is the status code with no body.
func TestNew_banTemplateEmptyWarnsAndServesEmptyBody(t *testing.T) {
	b, logged := newBouncerWithBanPath(t, "")
	if got := countLogLines(logged, `"level":"WARN"`, `"msg":"`+msgBanTemplateUnavailable+`"`, `"reason":"empty"`); got != 1 {
		t.Fatalf("want one ban template WARN with reason empty, got %s", logged)
	}
	if got := countLogLines(logged, `"level":"ERROR"`); got != 0 {
		t.Fatalf("an empty ban path must not log at ERROR, got %s", logged)
	}
	assertBanServesEmptyBody(t, b)
}

// TestNew_banTemplateUnloadableLogsErrorAndServesEmptyBody proves a set bouncerBanFilePath that
// cannot be read or parsed logs one ERROR with reason unloadable, New still succeeds, and a ban
// is the status code with no body.
func TestNew_banTemplateUnloadableLogsErrorAndServesEmptyBody(t *testing.T) {
	tests := []struct {
		name    string
		banPath func(t *testing.T) string
	}{
		{
			name: "missing file",
			banPath: func(t *testing.T) string {
				t.Helper()
				return filepath.Join(t.TempDir(), "missing-ban.html")
			},
		},
		{
			name: "template that does not parse",
			banPath: func(t *testing.T) string {
				t.Helper()
				path := filepath.Join(t.TempDir(), "broken-ban.html")
				if err := os.WriteFile(path, []byte("<p>{{ .RemediationReason </p>"), 0o600); err != nil {
					t.Fatal(err)
				}
				return path
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, logged := newBouncerWithBanPath(t, tc.banPath(t))
			if got := countLogLines(logged, `"level":"ERROR"`, `"msg":"`+msgBanTemplateUnavailable+`"`, `"reason":"unloadable"`); got != 1 {
				t.Fatalf("want one ban template ERROR with reason unloadable, got %s", logged)
			}
			if got := countLogLines(logged, `"msg":"`+msgBanTemplateUnavailable+`"`); got != 1 {
				t.Fatalf("want the ban template line once, got %s", logged)
			}
			assertBanServesEmptyBody(t, b)
		})
	}
}
