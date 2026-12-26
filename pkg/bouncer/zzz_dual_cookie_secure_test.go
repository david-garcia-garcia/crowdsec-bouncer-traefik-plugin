package bouncer

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
)

// TestDualCookieSecureFollowsConstructorScheme checks both cookies' Secure under proto and TLS.
func TestDualCookieSecureFollowsConstructorScheme(t *testing.T) {
	cases := []struct {
		name   string
		proto  string
		tlsOn  bool
		secure bool
	}{
		{name: "https proto", proto: "https", secure: true},
		{name: "TLS fallback", tlsOn: true, secure: true},
		{name: "http proto", proto: "http", tlsOn: true, secure: false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			assertChallengeCookieSecure(t, testCase.proto, testCase.tlsOn, testCase.secure)
			assertGateCookieSecure(t, testCase.proto, testCase.tlsOn, testCase.secure)
		})
	}
}

// originFormRequest is a Traefik-like request: empty URL.Scheme and URL.Host, Host set.
func originFormRequest(method, path string, body io.Reader, proto string, tlsOn bool) *http.Request {
	req := httptest.NewRequest(method, path, body)
	req.Host = "app.example"
	req.URL.Scheme = ""
	req.URL.Host = ""
	if proto != "" {
		req.Header.Set("X-Forwarded-Proto", proto)
	}
	if tlsOn {
		req.TLS = &tls.ConnectionState{}
	}
	return req
}

// cookieNamed returns the first cookie with name, or nil.
func cookieNamed(cookies []*http.Cookie, name string) *http.Cookie {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

// assertChallengeCookieSecure drives AppSec challenge relay and checks __crowdsec_challenge.Secure.
// The stub AppSec never sets Secure and ignores the URI, so Secure can only come from the bouncer.
func assertChallengeCookieSecure(t *testing.T, proto string, tlsOn, wantSecure bool) {
	t.Helper()
	rw := relayChallengeCookiesForTest(t, proto, tlsOn, []string{"__crowdsec_challenge=e2e; Path=/; HttpOnly"})
	got := cookieNamed(rw.Result().Cookies(), "__crowdsec_challenge")
	if got == nil {
		t.Fatal("missing __crowdsec_challenge")
	}
	if got.Secure != wantSecure {
		t.Fatalf("__crowdsec_challenge Secure=%v want %v", got.Secure, wantSecure)
	}
}

// relayChallengeCookiesForTest serves a challenge whose user_cookies are cookies through a stub
// AppSec and returns the recorder of the client response.
func relayChallengeCookiesForTest(t *testing.T, proto string, tlsOn bool, cookies []string) *httptest.ResponseRecorder {
	t.Helper()
	b, appsecServer := testBouncerWithAppsec(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"action":            "challenge",
			"http_status":       200,
			"user_body_content": "<html>challenge</html>",
			"user_cookies":      cookies,
		})
	}, nil)
	t.Cleanup(appsecServer.Close)

	req := originFormRequest(http.MethodGet, "/protected", nil, proto, tlsOn)
	rw := httptest.NewRecorder()
	continueAfterLAPIForTest(b, rw, testClientRequest(req, "192.0.2.10"))
	return rw
}

// secureAttributeCountForTest counts Secure attribute tokens in a raw Set-Cookie value.
// http.Cookie.Secure is a bool and would hide a doubled attribute.
func secureAttributeCountForTest(setCookie string) int {
	count := 0
	for _, attribute := range strings.Split(setCookie, ";")[1:] {
		name, _, _ := strings.Cut(attribute, "=")
		if strings.EqualFold(strings.TrimSpace(name), "Secure") {
			count++
		}
	}
	return count
}

// TestRelayedAppsecCookieRawSetCookie checks the raw Set-Cookie headers the relay writes:
// Secure is appended once under https, never doubled or removed, and values do not count.
func TestRelayedAppsecCookieRawSetCookie(t *testing.T) {
	cases := []struct {
		name    string
		proto   string
		cookies []string
		want    []string
	}{
		{
			name:    "https appends Secure",
			proto:   "https",
			cookies: []string{"__crowdsec_challenge=abc; Path=/; HttpOnly; SameSite=Lax"},
			want:    []string{"__crowdsec_challenge=abc; Path=/; HttpOnly; SameSite=Lax; Secure"},
		},
		{
			name:    "http leaves the cookie unchanged",
			proto:   "http",
			cookies: []string{"__crowdsec_challenge=abc; Path=/; HttpOnly"},
			want:    []string{"__crowdsec_challenge=abc; Path=/; HttpOnly"},
		},
		{
			name:    "lower-case secure under https is not doubled",
			proto:   "https",
			cookies: []string{"__crowdsec_challenge=abc; Path=/; secure"},
			want:    []string{"__crowdsec_challenge=abc; Path=/; secure"},
		},
		{
			name:    "Secure under http is kept",
			proto:   "http",
			cookies: []string{"__crowdsec_challenge=abc; Path=/; SameSite=None; Secure; Partitioned"},
			want:    []string{"__crowdsec_challenge=abc; Path=/; SameSite=None; Secure; Partitioned"},
		},
		{
			name:    "Secure inside values under http adds nothing",
			proto:   "http",
			cookies: []string{"v=Secure; Path=/Secure"},
			want:    []string{"v=Secure; Path=/Secure"},
		},
		{
			name:    "Secure inside values under https appends one",
			proto:   "https",
			cookies: []string{"v=Secure; Path=/Secure"},
			want:    []string{"v=Secure; Path=/Secure; Secure"},
		},
		{
			name:    "two cookies are two headers each handled",
			proto:   "https",
			cookies: []string{"a=1; Path=/", "b=2; Path=/; Secure"},
			want:    []string{"a=1; Path=/; Secure", "b=2; Path=/; Secure"},
		},
		{
			name:    "empty entry under https is written unchanged",
			proto:   "https",
			cookies: []string{""},
			want:    []string{""},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			rw := relayChallengeCookiesForTest(t, testCase.proto, false, testCase.cookies)
			got := rw.Header().Values("Set-Cookie")
			if len(got) != len(testCase.want) {
				t.Fatalf("Set-Cookie=%q want %q", got, testCase.want)
			}
			for i := range got {
				if got[i] != testCase.want[i] {
					t.Fatalf("Set-Cookie[%d]=%q want %q", i, got[i], testCase.want[i])
				}
				if testCase.proto == "https" && got[i] != "" && secureAttributeCountForTest(got[i]) != 1 {
					t.Fatalf("Set-Cookie[%d]=%q Secure count=%d want 1", i, got[i], secureAttributeCountForTest(got[i]))
				}
			}
		})
	}
}

// TestRelayedAppsecCookie is a table test of the relay helper alone.
func TestRelayedAppsecCookie(t *testing.T) {
	cases := []struct {
		name   string
		entry  string
		secure bool
		want   string
	}{
		{name: "https appends", entry: "a=1; Path=/", secure: true, want: "a=1; Path=/; Secure"},
		{name: "http unchanged", entry: "a=1; Path=/", secure: false, want: "a=1; Path=/"},
		{name: "existing Secure kept", entry: "a=1; Secure", secure: true, want: "a=1; Secure"},
		{name: "mixed case with spaces", entry: "a=1;  sEcUrE ; HttpOnly", secure: true, want: "a=1;  sEcUrE ; HttpOnly"},
		{name: "Secure with a value counts", entry: "a=1; Secure=1", secure: true, want: "a=1; Secure=1"},
		{name: "tab before attribute", entry: "a=1;\tSecure", secure: true, want: "a=1;\tSecure"},
		{name: "value named Secure is not the attribute", entry: "Secure=1", secure: true, want: "Secure=1; Secure"},
		{name: "attribute value is not the attribute", entry: "a=1; Path=/Secure", secure: true, want: "a=1; Path=/Secure; Secure"},
		{name: "trailing separator trimmed", entry: "a=1; Path=/; ", secure: true, want: "a=1; Path=/; Secure"},
		{name: "bare name", entry: "a=1", secure: true, want: "a=1; Secure"},
		{name: "empty entry unchanged", entry: "", secure: true, want: ""},
		{name: "blank entry unchanged", entry: "  ", secure: true, want: "  "},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := relayedAppsecCookie(testCase.entry, testCase.secure); got != testCase.want {
				t.Fatalf("relayedAppsecCookie(%q, %v)=%q want %q", testCase.entry, testCase.secure, got, testCase.want)
			}
		})
	}
}

// assertGateCookieSecure drives a captcha solve through the plugin and checks crowdsec_captcha_gate.Secure.
func assertGateCookieSecure(t *testing.T, proto string, tlsOn, wantSecure bool) {
	t.Helper()
	siteverify := connectiontest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	t.Cleanup(siteverify.Close)
	client := testCaptchaClient(t, "/fast.js", "", siteverify.URL+"/siteverify", siteverify.Client())
	b, _ := testCaptchaRoutingBouncer(t, client)

	form := url.Values{}
	form.Set("dummy-captcha-response", "ok")
	req := originFormRequest(http.MethodPost, "/protected", strings.NewReader(form.Encode()), proto, tlsOn)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rw := httptest.NewRecorder()
	b.handleRemediationServeHTTP(rw, testClientRequest(req, testCaptchaRemoteIP), decisionscope.CaptchaValue, "cscli")
	got := cookieNamed(rw.Result().Cookies(), "crowdsec_captcha_gate")
	if got == nil {
		t.Fatal("missing crowdsec_captcha_gate")
	}
	if got.Secure != wantSecure {
		t.Fatalf("crowdsec_captcha_gate Secure=%v want %v", got.Secure, wantSecure)
	}
}
