package bouncer

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// Test_captchaGateCookieDomains_perRouter proves routers that share one captcha each write the gate cookie
// for their own bouncerCaptchaGateCookieDomains, and that a router without the list accepts a shared cookie.
func Test_captchaGateCookieDomains_perRouter(t *testing.T) {
	siteverify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	t.Cleanup(siteverify.Close)
	shared := testCaptchaClient(t, "/fast.js", "", siteverify.URL+"/siteverify", siteverify.Client())

	newRouter := func(domains []string) *Bouncer {
		cfg := configuration.New()
		cfg.BouncerEnabled = true
		cfg.CaptchaInstanceName = "shared"
		cfg.BouncerCaptchaGateCookieDomains = domains
		b, err := New(http.NotFoundHandler(), "test", cfg, trustedIPCheckers(t, cfg), Subscriptions{Captcha: true}, logger.New("ERROR"))
		if err != nil {
			t.Fatal(err)
		}
		bindTestCaptcha(b, shared)
		return b
	}

	cases := []struct {
		name    string
		domains []string
		host    string
		want    string
	}{
		{name: "site A", domains: []string{" Example.COM "}, host: "app.example.com", want: "example.com"},
		{name: "site B", domains: []string{"example.org"}, host: "app.example.org", want: "example.org"},
		{name: "no list", domains: nil, host: "app.example.com", want: ""},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			solve := httptest.NewRequest(http.MethodPost, "http://"+testCase.host+"/", strings.NewReader("dummy-captcha-response=ok"))
			solve.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rw := httptest.NewRecorder()
			if !newRouter(testCase.domains).handleRemediationServeHTTP(rw, testClientRequest(solve, testCaptchaRemoteIP), decisionscope.CaptchaValue, "cscli") {
				t.Fatal("the captcha must answer the solve")
			}
			cookies := rw.Result().Cookies()
			if rw.Code != http.StatusFound || len(cookies) != 1 {
				t.Fatalf("solve: got %d with %d cookies, want 302 with 1", rw.Code, len(cookies))
			}
			if cookies[0].Domain != testCase.want {
				t.Fatalf("Domain = %q, want %q", cookies[0].Domain, testCase.want)
			}

			sibling := httptest.NewRequest(http.MethodGet, "http://api.example.com/", nil)
			sibling.AddCookie(&http.Cookie{Name: cookies[0].Name, Value: cookies[0].Value})
			if newRouter(nil).handleRemediationServeHTTP(httptest.NewRecorder(), testClientRequest(sibling, testCaptchaRemoteIP), decisionscope.CaptchaValue, "cscli") {
				t.Fatal("a router without the list must accept the gate cookie of another router")
			}
		})
	}
}
