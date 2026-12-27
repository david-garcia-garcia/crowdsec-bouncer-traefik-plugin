package captcha

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

// testHostRequest is a GET whose Host header is host.
func testHostRequest(host string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = host
	return req
}

// Test_gateCookieDomainFor covers which listed domain covers a request host.
func Test_gateCookieDomainFor(t *testing.T) {
	cases := []struct {
		name    string
		host    string
		domains []string
		want    string
	}{
		{name: "subdomain, case and port ignored", host: "App.Example.com:8443", domains: []string{"example.com"}, want: "example.com"},
		{name: "host equals the entry", host: "example.com", domains: []string{"example.com"}, want: "example.com"},
		{name: "shortest entry wins", host: "a.app.example.com", domains: []string{"app.example.com", "example.com"}, want: "example.com"},
		{name: "suffix without a dot", host: "apiexample.com", domains: []string{"example.com"}},
		{name: "parent of the entry", host: "example.com", domains: []string{"app.example.com"}},
		{name: "unlisted host", host: "www.example.net", domains: []string{"example.com", "example.org"}},
		{name: "trailing dot", host: "app.example.com.", domains: []string{"example.com"}},
		{name: "trailing dot and port", host: "APP.example.com.:8443", domains: []string{"example.com"}},
		{name: "IPv4 host", host: "192.0.2.1:8080", domains: []string{"example.com"}},
		{name: "IPv6 host", host: "[2001:db8::1]:8080", domains: []string{"example.com"}},
		{name: "empty host", host: "", domains: []string{"example.com"}},
		{name: "empty list", host: "app.example.com", domains: nil},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got := gateCookieDomainFor(testCase.domains, testCaptchaRequest(testHostRequest(testCase.host), ""))
			if got != testCase.want {
				t.Fatalf("domain for %q = %q, want %q", testCase.host, got, testCase.want)
			}
		})
	}
}

// Test_setGateCookie_hostOnlyHeader pins the whole Set-Cookie header of a host-only gate cookie.
func Test_setGateCookie_hostOnlyHeader(t *testing.T) {
	cases := []struct {
		proto string
		want  string
	}{
		{proto: "http", want: "crowdsec_captcha_gate=v; Path=/; Max-Age=60; HttpOnly; SameSite=Lax"},
		{proto: "https", want: "crowdsec_captcha_gate=v; Path=/; Max-Age=60; HttpOnly; Secure; SameSite=Lax"},
	}
	for _, testCase := range cases {
		t.Run(testCase.proto, func(t *testing.T) {
			httpReq := testHostRequest("app.example.com")
			httpReq.Header.Set("X-Forwarded-Proto", testCase.proto)
			req := testCaptchaRequest(httpReq, "")
			rw := httptest.NewRecorder()
			setGateCookie(rw, req, "v", 60, gateCookieDomainFor(nil, req))
			if got := rw.Header().Get("Set-Cookie"); got != testCase.want {
				t.Fatalf("Set-Cookie = %q, want %q", got, testCase.want)
			}
		})
	}
}

// TestOpen_solveWritesConfiguredCookieDomain proves the configured list reaches the Set-Cookie of a solve
// on a Client that Open built, and that another host behind the plugin accepts that cookie.
func TestOpen_solveWritesConfiguredCookieDomain(t *testing.T) {
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })
	siteverify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	t.Cleanup(siteverify.Close)

	cfg := testOwnerConfig(t, "10s")
	cfg.CaptchaProvider = configuration.CustomProvider
	cfg.CaptchaCustomJsURL = "/dummy.js"
	cfg.CaptchaCustomKey = "dummy-captcha"
	cfg.CaptchaCustomResponse = "dummy-captcha-response"
	cfg.CaptchaCustomValidateURL = siteverify.URL + "/siteverify"
	cfg.CaptchaGateCookieDomains = []string{" Example.COM "}
	client, err := Open(context.Background(), cfg, logger.New("ERROR"), "cs-owner", "")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		host string
		want string
	}{
		{host: "app.example.com", want: "example.com"},
		{host: "www.example.net", want: ""},
	}
	for _, testCase := range cases {
		t.Run(testCase.host, func(t *testing.T) {
			solve := solverPOST()
			solve.Host = testCase.host
			rw := httptest.NewRecorder()
			client.ServeHTTP(rw, testCaptchaRequest(solve, "192.0.2.10"), "", "")
			cookies := rw.Result().Cookies()
			if rw.Code != http.StatusFound || len(cookies) != 1 {
				t.Fatalf("solve: got %d with %d cookies, want 302 with 1", rw.Code, len(cookies))
			}
			if cookies[0].Domain != testCase.want {
				t.Fatalf("Domain = %q, want %q", cookies[0].Domain, testCase.want)
			}
			sibling := testHostRequest("api.example.com")
			sibling.AddCookie(&http.Cookie{Name: cookies[0].Name, Value: cookies[0].Value})
			if !client.Check(testCaptchaRequest(sibling, "192.0.2.10")) {
				t.Fatal("another host must accept the gate cookie")
			}
		})
	}
}

// TestOwnershipKey_GateCookieDomains proves the normalized list is on the ownership key.
func TestOwnershipKey_GateCookieDomains(t *testing.T) {
	left := testOwnerConfig(t, "10s")
	left.CaptchaGateCookieDomains = []string{"example.com", "example.org"}
	same := *left
	same.CaptchaGateCookieDomains = []string{"Example.ORG", " example.com", "example.com"}
	if OwnershipKey(left, "mw") != OwnershipKey(&same, "mw") {
		t.Fatal("lists that differ in case, spaces, order or duplicates must give the same ownership key")
	}
	other := *left
	other.CaptchaGateCookieDomains = []string{"example.com"}
	if OwnershipKey(left, "mw") == OwnershipKey(&other, "mw") {
		t.Fatal("a removed domain must change the ownership key")
	}
}

// TestOwnershipKey_EmptyGateCookieDomainsKeepsKey proves an empty list leaves no trace in the ownership key:
// it is the hash of the same payload without the field.
func TestOwnershipKey_EmptyGateCookieDomainsKeepsKey(t *testing.T) {
	cfg := testOwnerConfig(t, "10s")
	cfg.CaptchaGateCookieDomains = []string{}
	encoded, err := json.Marshal(ownershipFrom(cfg, "mw"))
	if err != nil {
		t.Fatal(err)
	}
	// Same field order as ownership, without gateCookieDomains.
	type ownershipWithoutDomains struct {
		MiddlewareName                   string `json:"middlewareName"`
		Provider                         string `json:"provider"`
		SiteKey                          string `json:"siteKey"`
		SecretKey                        string `json:"secretKey"`
		GateSecret                       string `json:"gateSecret"`
		GateBindIP                       bool   `json:"gateBindIp"`
		CaptchaFilePath                  string `json:"captchaFilePath"`
		GracePeriodSeconds               int64  `json:"gracePeriodSeconds"`
		SiteverifyHTTPTimeout            int64  `json:"siteverifyHttpTimeout"`
		CustomJsURL                      string `json:"customJsUrl"`
		CustomChallengeURL               string `json:"customChallengeUrl"`
		CustomKey                        string `json:"customKey"`
		CustomResponse                   string `json:"customResponse"`
		CustomValidateURL                string `json:"customValidateUrl"`
		CustomValidateBody               string `json:"customValidateBody"`
		EnterpriseAction                 string `json:"enterpriseAction"`
		EnterpriseAPIKey                 string `json:"enterpriseApiKey"`
		EnterpriseKeyType                string `json:"enterpriseKeyType"`
		EnterpriseMinScore               string `json:"enterpriseMinScore"`
		EnterpriseProjectID              string `json:"enterpriseProjectId"`
		EnterpriseScoreDelayMilliseconds int64  `json:"enterpriseScoreDelayMilliseconds"`
		LogFormat                        string `json:"logFormat"`
		LogLevel                         string `json:"logLevel"`
	}
	var without ownershipWithoutDomains
	if err := json.Unmarshal(encoded, &without); err != nil {
		t.Fatal(err)
	}
	if want := ownerKeyPrefix + hashJSON(without); OwnershipKey(cfg, "mw") != want {
		t.Fatalf("ownership key = %q, want %q", OwnershipKey(cfg, "mw"), want)
	}
}
