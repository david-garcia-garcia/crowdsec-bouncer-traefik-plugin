package captcha

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"text/template"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/answerwriter"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
)

// goneClient is a client writer whose connection is closed.
type goneClient struct{ *httptest.ResponseRecorder }

func (goneClient) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// TestServeHTTP_clientWriteErrorIsNotLogged proves the captcha page leaves a client that is gone to the
// bouncer, which logs it once, while an error of the operator template is still logged here.
func TestServeHTTP_clientWriteErrorIsNotLogged(t *testing.T) {
	page := strings.Repeat("x", 8192)
	for _, tc := range []struct {
		name, body string
		wantLog    bool
	}{
		{"client gone", page, false},
		{"broken template", `{{ call .SiteKey }}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log, sink := newTestLogSink(slog.LevelInfo)
			client := &Client{log: log, template: template.Must(template.New("captcha").Parse(tc.body))}
			httpReq := httptest.NewRequest(http.MethodGet, "/", nil)
			answer := answerwriter.New(goneClient{httptest.NewRecorder()}, httpReq, time.Minute)
			client.ServeHTTP(answer, clientrequest.New(httpReq, "192.0.2.1", nil), "", "")
			if got := strings.Contains(sink.String(), "captchaTemplateServe"); got != tc.wantLog {
				t.Fatalf("logged = %v, want %v:\n%s", got, tc.wantLog, sink.String())
			}
		})
	}
}
