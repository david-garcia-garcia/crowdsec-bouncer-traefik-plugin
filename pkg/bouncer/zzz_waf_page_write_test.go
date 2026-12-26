package bouncer

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
)

// TestAppsecRelay_contentLength proves a relayed AppSec page carries its length, and that a method or a
// status without a body gets neither the page nor a length the plugin made up.
func TestAppsecRelay_contentLength(t *testing.T) {
	const page = "<html>slow down</html>"
	tests := []struct {
		name, method, status, wantLength, wantBody string
	}{
		{name: "page", method: http.MethodGet, status: "403", wantLength: "22", wantBody: page},
		{name: "HEAD", method: http.MethodHead, status: "403"},
		{name: "204", method: http.MethodGet, status: "204"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, _, _ := testAppsecVerdictBouncer(t, appsecAnswers(http.StatusForbidden, `{"action":"tarpit","http_status":`+tt.status+`,"user_body_content":"`+page+`"}`), nil)
			rw := httptest.NewRecorder()
			continueAfterLAPIForTest(b, rw, testClientRequest(httptest.NewRequest(tt.method, "http://example.com/", nil), testCaptchaRemoteIP))
			if got := rw.Header().Get("Content-Length"); got != tt.wantLength || rw.Body.String() != tt.wantBody {
				t.Fatalf("Content-Length=%q body=%q want %q and %q", got, rw.Body.String(), tt.wantLength, tt.wantBody)
			}
		})
	}
}

// goneVisitor fails every body write, like a connection the client closed.
type goneVisitor struct{ *httptest.ResponseRecorder }

func (goneVisitor) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// TestWAFPageWriteError_isLoggedOnBothLegs proves a page that could not be sent leaves a WARN on each leg.
func TestWAFPageWriteError_isLoggedOnBothLegs(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	appsecBouncer, _, _ := testAppsecVerdictBouncer(t, appsecAnswers(http.StatusForbidden, `{"action":"tarpit","http_status":403,"user_body_content":"page"}`), nil)
	appsecBouncer.log = log
	continueAfterLAPIForTest(appsecBouncer, goneVisitor{httptest.NewRecorder()}, testClientRequest(httptest.NewRequest(http.MethodGet, "http://example.com/", nil), testCaptchaRemoteIP))

	modsecBouncer, _ := testModsecBouncer(t, configuration.FailureActionPassthrough, nil)
	modsecBouncer.log = log
	bindTestModSec(modsecBouncer, blockingModsec(t))
	modsecBouncer.ServeHTTP(goneVisitor{httptest.NewRecorder()}, testModsecRequest("/?test=../etc"))

	for _, want := range []string{"could not write appsec response", "could not write modsec block"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("missing WARN %q\n%s", want, logs.String())
		}
	}
}
