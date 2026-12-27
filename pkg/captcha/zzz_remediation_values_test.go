package captcha

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestRemediationHeaderValues_areTheCallersUnchanged proves the challenge page carries challengeValue, and the
// Pass 302 and WriteSolvedRedirect carry solvedValue, each exactly as the caller formatted it.
func TestRemediationHeaderValues_areTheCallersUnchanged(t *testing.T) {
	const (
		challengeValue = "a=captcha,r=lapi,o=cscli,lapi=blocked"
		solvedValue    = "a=captcha,r=solved,lapi=blocked"
	)
	provider := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write([]byte(`{"success":true}`))
	}))
	t.Cleanup(provider.Close)
	client := newTestSiteverifyClient(t, provider.URL, provider.Client())
	page := httptest.NewRecorder()
	client.ServeHTTP(page, testCaptchaRequest(httptest.NewRequest(http.MethodGet, "/foo", nil), "192.0.2.10"), "X-Remediation", challengeValue, solvedValue)
	solve := httptest.NewRecorder()
	client.ServeHTTP(solve, testCaptchaRequest(solverPOST(), "192.0.2.10"), "X-Remediation", challengeValue, solvedValue)
	redirect := httptest.NewRecorder()
	client.WriteSolvedRedirect(redirect, testCaptchaRequest(solverPOST(), "192.0.2.10"), "X-Remediation", solvedValue)
	for _, answer := range []struct {
		name       string
		rw         *httptest.ResponseRecorder
		wantStatus int
		want       string
	}{
		{"challenge page", page, http.StatusOK, challengeValue},
		{"first solve", solve, http.StatusFound, solvedValue},
		{"second-tab redirect", redirect, http.StatusFound, solvedValue},
	} {
		if got := answer.rw.Header().Get("X-Remediation"); answer.rw.Code != answer.wantStatus || got != answer.want {
			t.Fatalf("%s: %d %q want %d %q", answer.name, answer.rw.Code, got, answer.wantStatus, answer.want)
		}
	}
}
