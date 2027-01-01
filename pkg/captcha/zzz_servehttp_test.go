package captcha

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
)

// Test_ServeHTTP_dummyProviderSolveIssuesGateCookie is the in-process stand-in
// for mock e2e captcha: custom provider + always-pass siteverify + form POST.
func Test_ServeHTTP_dummyProviderSolveIssuesGateCookie(t *testing.T) {
	siteverify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	t.Cleanup(siteverify.Close)

	templatePath := filepath.Join(t.TempDir(), "captcha.html")
	if err := os.WriteFile(templatePath, []byte("E2E_CAPTCHA_PAGE_MARKER"), 0o600); err != nil {
		t.Fatal(err)
	}

	client := &Client{}
	err := client.New(
		slog.Default(),
		siteverify.Client(),
		"custom",
		siteverify.URL+"/dummy.js",
		"",
		"dummy-captcha",
		"dummy-captcha-response",
		siteverify.URL+"/siteverify",
		"",
		"e2e-dummy-site",
		"e2e-dummy-secret",
		"e2e-gate-secret",
		true,
		templatePath,
		3600,
		Enterprise{},
	)
	if err != nil {
		t.Fatal(err)
	}

	getRW := httptest.NewRecorder()
	client.ServeHTTP(getRW, testCaptchaRequest(httptest.NewRequest(http.MethodGet, "/foo", nil), "1.2.3.4"), "", "", "")
	if getRW.Code != http.StatusOK || !strings.Contains(getRW.Body.String(), "E2E_CAPTCHA_PAGE_MARKER") {
		t.Fatalf("GET want captcha page, got %d %q", getRW.Code, getRW.Body.String())
	}
	if got := getRW.Header().Get("Cache-Control"); got != "no-cache, no-store" {
		t.Fatalf("GET Cache-Control=%q want no-cache, no-store", got)
	}

	emptyPOST := httptest.NewRequest(http.MethodPost, "/foo", strings.NewReader(""))
	emptyPOST.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	emptyRW := httptest.NewRecorder()
	client.ServeHTTP(emptyRW, testCaptchaRequest(emptyPOST, "1.2.3.4"), "", "", "")
	if emptyRW.Code != http.StatusOK {
		t.Fatalf("POST without field want 200, got %d", emptyRW.Code)
	}

	form := url.Values{}
	form.Set("dummy-captcha-response", "ok")
	solveReq := httptest.NewRequest(http.MethodPost, "/foo", strings.NewReader(form.Encode()))
	solveReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	solveRW := httptest.NewRecorder()
	client.ServeHTTP(solveRW, testCaptchaRequest(solveReq, "1.2.3.4"), "X-Remediation", "a=captcha,r=lapi", "a=captcha,r=solved")
	if solveRW.Code != http.StatusFound {
		body, _ := io.ReadAll(solveRW.Result().Body)
		t.Fatalf("solve want 302, got %d %s", solveRW.Code, body)
	}
	if got := solveRW.Header().Get("X-Remediation"); got != "a=captcha,r=solved" {
		t.Fatalf("solve remediation %q want a=captcha,r=solved", got)
	}
	if got := solveRW.Header().Get("Cache-Control"); got != "no-cache, no-store" {
		t.Fatalf("solve Cache-Control=%q want no-cache, no-store", got)
	}
	cookie := solveRW.Result().Header.Get("Set-Cookie")
	if !strings.Contains(cookie, gateCookieName+"=") {
		t.Fatalf("solve missing gate cookie: %s", cookie)
	}

	follow := httptest.NewRequest(http.MethodGet, "/foo", nil)
	follow.Header.Set("Cookie", cookie)
	if !client.Check(testCaptchaRequest(follow, "1.2.3.4")).Passed {
		t.Fatal("Check same IP should pass after solve")
	}
	if client.Check(testCaptchaRequest(follow, "5.6.7.8")).Passed {
		t.Fatal("Check other IP should fail when bind-IP is on")
	}
}

// Test_ServeHTTP_queryTokenSolvesWithoutBody covers Traefik Yaegi leaving POST form empty.
func Test_ServeHTTP_queryTokenSolvesWithoutBody(t *testing.T) {
	siteverify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	t.Cleanup(siteverify.Close)

	templatePath := filepath.Join(t.TempDir(), "captcha.html")
	if err := os.WriteFile(templatePath, []byte("E2E_CAPTCHA_PAGE_MARKER"), 0o600); err != nil {
		t.Fatal(err)
	}

	client := &Client{}
	if err := client.New(
		slog.Default(),
		siteverify.Client(),
		"custom",
		siteverify.URL+"/dummy.js",
		"",
		"dummy-captcha",
		"dummy-captcha-response",
		siteverify.URL+"/siteverify",
		"",
		"e2e-dummy-site",
		"e2e-dummy-secret",
		"e2e-gate-secret",
		true,
		templatePath,
		3600,
		Enterprise{},
	); err != nil {
		t.Fatal(err)
	}

	solveReq := httptest.NewRequest(http.MethodPost, "/foo?dummy-captcha-response=ok", nil)
	solveRW := httptest.NewRecorder()
	client.ServeHTTP(solveRW, testCaptchaRequest(solveReq, "1.2.3.4"), "", "", "")
	if solveRW.Code != http.StatusFound {
		t.Fatalf("query-token solve want 302, got %d", solveRW.Code)
	}
}

// TestHunt_siteverifyJSONContentTypeIsCaseInsensitive proves a mixed-case
// siteverify Content-Type still issues the gate cookie and 302.
func TestHunt_siteverifyJSONContentTypeIsCaseInsensitive(t *testing.T) {
	siteverify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "Application/JSON")
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	t.Cleanup(siteverify.Close)

	templatePath := filepath.Join(t.TempDir(), "captcha.html")
	if err := os.WriteFile(templatePath, []byte("E2E_CAPTCHA_PAGE_MARKER"), 0o600); err != nil {
		t.Fatal(err)
	}

	client := &Client{}
	if err := client.New(
		slog.Default(),
		siteverify.Client(),
		"custom",
		siteverify.URL+"/dummy.js",
		"",
		"dummy-captcha",
		"dummy-captcha-response",
		siteverify.URL+"/siteverify",
		"",
		"e2e-dummy-site",
		"e2e-dummy-secret",
		"e2e-gate-secret",
		true,
		templatePath,
		3600,
		Enterprise{},
	); err != nil {
		t.Fatal(err)
	}

	form := url.Values{}
	form.Set("dummy-captcha-response", "ok")
	solveReq := httptest.NewRequest(http.MethodPost, "/foo", strings.NewReader(form.Encode()))
	solveReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	solveRW := httptest.NewRecorder()
	client.ServeHTTP(solveRW, testCaptchaRequest(solveReq, "1.2.3.4"), "", "", "")
	if solveRW.Code != http.StatusFound {
		body, _ := io.ReadAll(solveRW.Result().Body)
		t.Fatalf("solve want 302, got %d %s", solveRW.Code, body)
	}
	cookie := solveRW.Result().Header.Get("Set-Cookie")
	if !strings.Contains(cookie, gateCookieName+"=") {
		t.Fatalf("solve missing gate cookie: %s", cookie)
	}
}

// Test_ServeHTTP_jsonpSiteverifyContentTypeIsNotJSON proves a jsonp type token
// is not treated as JSON even when the body is success:true.
func Test_ServeHTTP_jsonpSiteverifyContentTypeIsNotJSON(t *testing.T) {
	siteverify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/jsonp")
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	t.Cleanup(siteverify.Close)

	templatePath := filepath.Join(t.TempDir(), "captcha.html")
	if err := os.WriteFile(templatePath, []byte("E2E_CAPTCHA_PAGE_MARKER"), 0o600); err != nil {
		t.Fatal(err)
	}

	client := &Client{}
	if err := client.New(
		slog.Default(),
		siteverify.Client(),
		"custom",
		siteverify.URL+"/dummy.js",
		"",
		"dummy-captcha",
		"dummy-captcha-response",
		siteverify.URL+"/siteverify",
		"",
		"e2e-dummy-site",
		"e2e-dummy-secret",
		"e2e-gate-secret",
		true,
		templatePath,
		3600,
		Enterprise{},
	); err != nil {
		t.Fatal(err)
	}

	form := url.Values{}
	form.Set("dummy-captcha-response", "ok")
	solveReq := httptest.NewRequest(http.MethodPost, "/foo", strings.NewReader(form.Encode()))
	solveReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	solveRW := httptest.NewRecorder()
	client.ServeHTTP(solveRW, testCaptchaRequest(solveReq, "1.2.3.4"), "", "", "")
	if solveRW.Code != http.StatusOK {
		t.Fatalf("jsonp siteverify want 200 challenge, got %d", solveRW.Code)
	}
	cookie := solveRW.Result().Header.Get("Set-Cookie")
	if strings.Contains(cookie, gateCookieName+"=") {
		t.Fatalf("jsonp siteverify must not mint gate cookie: %s", cookie)
	}
}

func Test_readFieldFromRequest_rawBodyWithoutContentType(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/foo", strings.NewReader("dummy-captcha-response=ok"))
	// No Content-Type: ParseForm skips the body; the raw ParseQuery path must still win.
	got := readFieldFromRequest(req, "dummy-captcha-response")
	if got != "ok" {
		t.Fatalf("got %q, want ok", got)
	}
}

// TestRequestDomain_readsTheRequestHostname proves the captcha and ban pages show req.Hostname(),
// and "This site" when the request has no host.
func TestRequestDomain_readsTheRequestHostname(t *testing.T) {
	for host, want := range map[string]string{"Shop.Example.:8443": "shop.example", "": "This site"} {
		httpReq := httptest.NewRequest(http.MethodGet, "/", nil)
		httpReq.Host = host
		if got := RequestDomain(clientrequest.New(httpReq, "", nil)); got != want {
			t.Errorf("RequestDomain for Host %q = %q want %q", host, got, want)
		}
	}
}
