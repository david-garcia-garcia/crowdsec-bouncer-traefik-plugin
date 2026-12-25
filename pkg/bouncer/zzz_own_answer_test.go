package bouncer

import (
	"errors"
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

// failingClient is a client writer whose body writes fail with err, or work when err is nil.
type failingClient struct {
	*httptest.ResponseRecorder
	err error
}

func (c *failingClient) Write(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	return c.ResponseRecorder.Write(p)
}
func (c *failingClient) SetWriteDeadline(time.Time) error { return nil }

// TestFinishOwnAnswer_CutIsInTheVerdictHeader proves a ban page that does not reach the client is marked in
// the header map the access log reads, and not in the headers the client was sent.
func TestFinishOwnAnswer_CutIsInTheVerdictHeader(t *testing.T) {
	page := template.Must(template.New("ban").Parse(strings.Repeat("x", 8192)))
	const verdict = "a=ban,r=lapi,o=CAPI"
	for _, tc := range []struct {
		name, header string
		err          error
		want         string
	}{
		{"delivered", "cs-remediation", nil, verdict},
		{"deadline passed", "cs-remediation", os.ErrDeadlineExceeded, verdict + ",w=timeout"},
		{"client left", "cs-remediation", errors.New("broken pipe"), verdict + ",w=closed"},
		{"header not configured", "", os.ErrDeadlineExceeded, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log, sink := newTestLogSink(0)
			b := &Bouncer{log: log, banTemplate: page, remediationStatusCode: http.StatusForbidden, remediationCustomHeader: tc.header}
			client := &failingClient{httptest.NewRecorder(), tc.err}
			httpReq := httptest.NewRequest(http.MethodGet, "/", nil)
			answer := answerwriter.New(client, httpReq, time.Minute)
			b.handleBanServeHTTP(answer, clientrequest.New(httpReq, "192.0.2.1", nil), "", headerReasonLAPI, "CAPI")
			b.finishOwnAnswer(answer)

			if got := client.Header().Get("cs-remediation"); got != tc.want {
				t.Errorf("header for the access log = %q, want %q", got, tc.want)
			}
			if sent := client.Result().Header.Get("cs-remediation"); strings.Contains(sent, "w=") {
				t.Errorf("the client was sent %q", sent)
			}
			if strings.Contains(sink.String(), "could not write") {
				t.Errorf("the cut was logged:\n%s", sink.String())
			}
		})
	}
}
