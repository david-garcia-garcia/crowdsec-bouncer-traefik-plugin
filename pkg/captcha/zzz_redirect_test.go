package captcha

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	configuration "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
)

// Test_captchaRedirects_stayOnSameOrigin covers both 302 answers: the solve, and the leftover form with a valid gate cookie.
func Test_captchaRedirects_stayOnSameOrigin(t *testing.T) {
	siteverify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	t.Cleanup(siteverify.Close)
	client := newTestCaptchaClient(t, configuration.CustomProvider, configuration.CaptchaCustomValidateBodyJSON, siteverify.URL+"/siteverify", siteverify.Client())

	tests := []struct {
		name   string
		target string
		want   string
	}{
		{name: "ordinary path keeps its spelling and query", target: "/a%2Fb/c?x=1&next=//z", want: "/a%2Fb/c?x=1&next=//z"},
		{name: "double slash", target: "//evil.example/x?a=1", want: "/evil.example/x?a=1"},
		{name: "triple slash", target: "///evil.example/", want: "/evil.example/"},
		{name: "slash and backslash", target: `/\evil.example/`, want: "/%5Cevil.example/"},
		{name: "absolute form", target: "http://evil.example/x?a=1", want: "/x?a=1"},
		{name: "absolute form with a double-slash path", target: "http://app.example//evil.example/", want: "/evil.example/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// net/http parses a request line with ParseRequestURI, which keeps "//host/x" a path.
			target, err := url.ParseRequestURI(tt.target)
			if err != nil {
				t.Fatal(err)
			}

			solve := solverPOST()
			solve.URL = target
			solveRW := httptest.NewRecorder()
			client.ServeHTTP(solveRW, testCaptchaRequest(solve, "192.0.2.10"), "", "", "")
			if got := solveRW.Header().Get("Location"); solveRW.Code != http.StatusFound || got != tt.want {
				t.Errorf("solve: got %d %q, want 302 %q", solveRW.Code, got, tt.want)
			}

			leftover := solverPOST()
			leftover.URL = target
			leftoverRW := httptest.NewRecorder()
			client.WriteSolvedRedirect(leftoverRW, testCaptchaRequest(leftover, "192.0.2.10"), "", "")
			if got := leftoverRW.Header().Get("Location"); leftoverRW.Code != http.StatusFound || got != tt.want {
				t.Errorf("leftover form: got %d %q, want 302 %q", leftoverRW.Code, got, tt.want)
			}
		})
	}
}
