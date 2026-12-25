package bouncer

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"text/template"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/answerwriter"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
)

// failingClient is a client writer whose body writes fail with err.
type failingClient struct {
	*httptest.ResponseRecorder
	err error
}

func (c *failingClient) Write([]byte) (int, error)        { return 0, c.err }
func (c *failingClient) SetWriteDeadline(time.Time) error { return nil }

// ownAnswerLog bans count requests on client and returns the log.
func ownAnswerLog(t *testing.T, client http.ResponseWriter, count int) string {
	t.Helper()
	log, sink := newTestLogSink(slog.LevelDebug)
	page, err := template.New("ban").Parse(strings.Repeat("x", 8192))
	if err != nil {
		t.Fatal(err)
	}
	b := &Bouncer{log: log, banTemplate: page, remediationStatusCode: http.StatusForbidden}
	for range count {
		httpReq := httptest.NewRequest(http.MethodGet, "http://app.example/page?token=secret", nil)
		answer := answerwriter.New(client, httpReq, time.Minute)
		b.handleBanServeHTTP(answer, clientrequest.New(httpReq, "192.0.2.1", nil), "", "", "")
		b.finishOwnAnswer(answer, httpReq, "192.0.2.1")
	}
	return sink.String()
}

// TestFinishOwnAnswer_ExpiredDeadlineWarnsOnce covers a client that did not read two pages in one window.
func TestFinishOwnAnswer_ExpiredDeadlineWarnsOnce(t *testing.T) {
	out := ownAnswerLog(t, &failingClient{httptest.NewRecorder(), os.ErrDeadlineExceeded}, 2)
	if got := strings.Count(out, msgAnswerWriteExpired); got != 1 {
		t.Fatalf("%d WARN lines for 2 expired responses, want 1:\n%s", got, out)
	}
	for _, want := range []string{`"level":"WARN"`, `"ip":"192.0.2.1"`, `"method":"GET"`, `"host":"app.example"`, `"path":"/page"`, `"timeout":"1m0s"`, `"error"`} {
		if !strings.Contains(out, want) {
			t.Errorf("the line has no %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, "secret") {
		t.Errorf("the query string reached the log:\n%s", out)
	}
}

// TestFinishOwnAnswer_ClientLeftIsDebug covers a client that closed the connection: one DEBUG line and
// nothing above it, from the write site either.
func TestFinishOwnAnswer_ClientLeftIsDebug(t *testing.T) {
	out := ownAnswerLog(t, &failingClient{httptest.NewRecorder(), errors.New("broken pipe")}, 1)
	if strings.Count(out, msgAnswerClientLeft) != 1 || !strings.Contains(out, "broken pipe") {
		t.Fatalf("want one DEBUG line with the error:\n%s", out)
	}
	if strings.Contains(out, `"level":"WARN"`) || strings.Contains(out, `"level":"ERROR"`) {
		t.Fatalf("a client that left is not a warning:\n%s", out)
	}
}
