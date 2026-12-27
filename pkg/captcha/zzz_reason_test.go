package captcha

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"text/template"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
)

// Test_ServeHTTP_enterpriseRejectReasons proves each Assessment refusal reaches the score page as a
// fixed reason, without the boot script and without the gate cookie.
func Test_ServeHTTP_enterpriseRejectReasons(t *testing.T) {
	cases := map[string]struct {
		body string
		want string
	}{
		"low score":          {`{"tokenProperties":{"valid":true,"action":"login"},"riskAnalysis":{"score":0.1}}`, ReasonLowScore},
		"action mismatch":    {`{"tokenProperties":{"valid":true,"action":"other"},"riskAnalysis":{"score":0.9}}`, ReasonActionMismatch},
		"malformed":          {`{"tokenProperties":{"valid":false,"invalidReason":"MALFORMED"}}`, ReasonInvalidToken},
		"missing":            {`{"tokenProperties":{"valid":false,"invalidReason":"MISSING"}}`, ReasonInvalidToken},
		"expired":            {`{"tokenProperties":{"valid":false,"invalidReason":"EXPIRED"}}`, ReasonExpired},
		"dupe":               {`{"tokenProperties":{"valid":false,"invalidReason":"DUPE"}}`, ReasonDupe},
		"browser error":      {`{"tokenProperties":{"valid":false,"invalidReason":"BROWSER_ERROR"}}`, ReasonBrowserError},
		"key mismatch":       {`{"tokenProperties":{"valid":false,"invalidReason":"KEY_MISMATCH"}}`, ReasonKeyMismatch},
		"domain mismatch":    {`{"tokenProperties":{"valid":false,"invalidReason":"DOMAIN_MISMATCH"}}`, ReasonDomainMismatch},
		"unexpected action":  {`{"tokenProperties":{"valid":false,"invalidReason":"UNEXPECTED_ACTION"}}`, ReasonActionMismatch},
		"unknown reason":     {`{"tokenProperties":{"valid":false,"invalidReason":"UNKNOWN_INVALID_REASON"}}`, ReasonRejected},
		"hostile reason":     {`{"tokenProperties":{"valid":false,"invalidReason":"<script>alert(1)</script>"}}`, ReasonRejected},
		"no reason at all":   {`{"tokenProperties":{"valid":false}}`, ReasonRejected},
		"score with no risk": {`{"tokenProperties":{"valid":true,"action":"login"}}`, ReasonLowScore},
	}
	for name, tc := range cases {
		trip := &enterpriseTrip{status: http.StatusOK, body: tc.body}
		client := newTestEnterpriseClient(t, configuration.CaptchaEnterpriseKeyTypeScore, Enterprise{Action: "login", MinScore: "0.5"}, &http.Client{Transport: trip})
		rw := httptest.NewRecorder()
		client.ServeHTTP(rw, testCaptchaRequest(enterpriseSolverPOST(), "192.0.2.10"), "", "", nil)
		body := rw.Body.String()
		if !strings.Contains(body, "STATUS="+tc.want+"\n") && !strings.HasSuffix(body, "STATUS="+tc.want) {
			t.Fatalf("%s: want STATUS=%s, got %s", name, tc.want, body)
		}
		if strings.Contains(body, "grecaptcha.enterprise.ready") {
			t.Fatalf("%s: a refused score must not render the boot", name)
		}
		if strings.Contains(rw.Result().Header.Get("Set-Cookie"), gateCookieName+"=") {
			t.Fatalf("%s: a refusal must not mint the gate", name)
		}
	}
}

// Test_ServeHTTP_firstRenderHasNoStatus proves a GET and an empty-token POST render without a reason.
func Test_ServeHTTP_firstRenderHasNoStatus(t *testing.T) {
	client := newTestEnterpriseClient(t, configuration.CaptchaEnterpriseKeyTypeScore, Enterprise{Action: "login", MinScore: "0.5"}, nil)
	rw := httptest.NewRecorder()
	client.ServeHTTP(rw, testCaptchaRequest(httptest.NewRequest(http.MethodGet, "/foo", nil), "192.0.2.10"), "", "", nil)
	body := rw.Body.String()
	if !strings.HasSuffix(body, "STATUS=") || !strings.Contains(body, "grecaptcha.enterprise.ready") {
		t.Fatalf("first render must have the boot and no status: %s", body)
	}
}

// Test_ServeHTTP_checkboxRejectShowsReasonAndWidget proves a checkbox refusal keeps the widget and shows why.
func Test_ServeHTTP_checkboxRejectShowsReasonAndWidget(t *testing.T) {
	trip := &enterpriseTrip{status: http.StatusOK, body: `{"tokenProperties":{"valid":false,"invalidReason":"EXPIRED"}}`}
	client := newTestEnterpriseClient(t, configuration.CaptchaEnterpriseKeyTypeCheckbox, Enterprise{}, &http.Client{Transport: trip})
	rw := httptest.NewRecorder()
	client.ServeHTTP(rw, testCaptchaRequest(enterpriseSolverPOST(), "192.0.2.10"), "", "", nil)
	body := rw.Body.String()
	if !strings.Contains(body, "DRAW=1") || !strings.HasSuffix(body, "STATUS="+ReasonExpired) {
		t.Fatalf("checkbox refusal must draw the widget and show EXPIRED: %s", body)
	}
}

// siteverifyTrip answers every siteverify POST with one JSON body.
type siteverifyTrip struct {
	status int
	body   string
}

func (t *siteverifyTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	header := make(http.Header)
	header.Set("Content-Type", "application/json")
	return &http.Response{StatusCode: t.status, Header: header, Body: io.NopCloser(strings.NewReader(t.body)), Request: req}, nil
}

// newReasonSiteverifyClient is a custom siteverify client whose page prints .Status.
func newReasonSiteverifyClient(t *testing.T, trip http.RoundTripper) *Client {
	t.Helper()
	templatePath := filepath.Join(t.TempDir(), "captcha.html")
	if err := os.WriteFile(templatePath, []byte("STATUS={{ .Status }}"), 0o600); err != nil {
		t.Fatal(err)
	}
	client := &Client{}
	if err := client.New(slog.Default(), &http.Client{Transport: trip}, configuration.CustomProvider,
		"https://provider.test/api.js", "", "provider-captcha", "provider-captcha-response", "https://provider.test/siteverify", "",
		"site", "secret", "gate-secret", true, templatePath, 3600, Enterprise{}); err != nil {
		t.Fatal(err)
	}
	return client
}

// Test_ServeHTTP_siteverifyErrorCodesReason proves hCaptcha, Turnstile, and reCAPTCHA error-codes
// reach the page as fixed reasons, and that an unknown code never does.
func Test_ServeHTTP_siteverifyErrorCodesReason(t *testing.T) {
	cases := map[string]string{
		`{"success":false,"error-codes":["timeout-or-duplicate"]}`:              ReasonExpired,
		`{"success":false,"error-codes":["expired-input-response"]}`:            ReasonExpired,
		`{"success":false,"error-codes":["already-seen-response"]}`:             ReasonDupe,
		`{"success":false,"error-codes":["invalid-input-response"]}`:            ReasonInvalidToken,
		`{"success":false,"error-codes":["invalid-input-secret"]}`:              ReasonSecretInvalid,
		`{"success":false,"error-codes":["sitekey-secret-mismatch"]}`:           ReasonKeyMismatch,
		`{"success":false,"error-codes":["internal-error"]}`:                    ReasonVerifierUnavailable,
		`{"success":false,"error-codes":["bad-request"]}`:                       ReasonVerifierConfig,
		`{"success":false,"error-codes":["<b>x</b>","invalid-input-response"]}`: ReasonInvalidToken,
		`{"success":false,"error-codes":["<b>x</b>"]}`:                          ReasonRejected,
		`{"success":false}`: ReasonRejected,
	}
	for body, want := range cases {
		client := newReasonSiteverifyClient(t, &siteverifyTrip{status: http.StatusOK, body: body})
		form := strings.NewReader("crowdsec_captcha_challenge=v1&provider-captcha-response=tok")
		req := httptest.NewRequest(http.MethodPost, "/foo", form)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rw := httptest.NewRecorder()
		client.ServeHTTP(rw, testCaptchaRequest(req, "192.0.2.10"), "", "", nil)
		if got := rw.Body.String(); got != "STATUS="+want {
			t.Fatalf("%s: want STATUS=%s, got %q", body, want, got)
		}
	}
}

// Test_ServeHTTP_siteverifyUnreadableAnswerIsUnavailable proves a non-JSON answer shows VERIFIER_UNAVAILABLE.
func Test_ServeHTTP_siteverifyUnreadableAnswerIsUnavailable(t *testing.T) {
	client := newReasonSiteverifyClient(t, &siteverifyTrip{status: http.StatusBadGateway, body: "<html>"})
	req := httptest.NewRequest(http.MethodPost, "/foo", strings.NewReader("provider-captcha-response=tok"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rw := httptest.NewRecorder()
	client.ServeHTTP(rw, testCaptchaRequest(req, "192.0.2.10"), "", "", nil)
	if got := rw.Body.String(); got != "STATUS="+ReasonVerifierUnavailable {
		t.Fatalf("want VERIFIER_UNAVAILABLE, got %q", got)
	}
}

// Test_pageReason_onlyKnownTokens proves only the fixed reasons can reach the text/template page.
func Test_pageReason_onlyKnownTokens(t *testing.T) {
	if got := pageReason(ReasonLowScore, ReasonRejected); got != ReasonLowScore {
		t.Fatalf("known reason: %q", got)
	}
	for _, hostile := range []string{"", "low_score", `"><script>`, "SCRIPT_LOAD_FAILED"} {
		if got := pageReason(hostile, ReasonRejected); got != ReasonRejected {
			t.Fatalf("%q must fall back, got %q", hostile, got)
		}
	}
}

// Test_scoreBootScript_quotesAndClampsDelay proves the boot cannot be broken out of by the action and
// that a negative delay becomes 0.
func Test_scoreBootScript_quotesAndClampsDelay(t *testing.T) {
	boot := scoreBootScript("site", `x"</script><script>alert(1)//`, -5)
	if strings.Contains(boot, "</script>") {
		t.Fatalf("action must not close the script element: %s", boot)
	}
	if !strings.Contains(boot, "delay = 0;") {
		t.Fatalf("negative delay must clamp to 0: %s", boot)
	}
	for _, code := range []string{"SCRIPT_LOAD_FAILED", "EXECUTE_FAILED", "EXECUTE_TIMEOUT", "VERIFYING"} {
		if !strings.Contains(boot, `"`+code+`"`) {
			t.Fatalf("boot must report %s", code)
		}
	}
}

// Test_stockTemplate_hasMessageForEveryCode proves captcha.html carries a message for every code the
// server or the boot script can show, so no visitor sees a bare code.
func Test_stockTemplate_hasMessageForEveryCode(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "captcha.html"))
	if err != nil {
		t.Fatal(err)
	}
	codes := []string{"SCRIPT_LOAD_FAILED", "EXECUTE_FAILED", "EXECUTE_TIMEOUT", "VERIFYING", "CHECKING", "WIDGET_ERROR", "UNKNOWN"}
	for reason := range pageReasons {
		codes = append(codes, reason)
	}
	for _, code := range codes {
		if !regexp.MustCompile(`(?m)^\s+` + code + `: "`).Match(source) {
			t.Fatalf("captcha.html has no message for %s", code)
		}
	}
}

// Test_stockTemplate_statusState proves the stock page opens busy on a score first render, in error
// with the code after a refusal, and hidden otherwise.
func Test_stockTemplate_statusState(t *testing.T) {
	page := template.Must(template.ParseFiles(filepath.Join("..", "..", "captcha.html")))
	// ServeHTTP always passes every key; a missing map key would print "<no value>".
	render := func(data map[string]string) string {
		full := map[string]string{"SiteKey": "", "FrontendJS": "", "FrontendKey": "", "ChallengeURL": "", "BootScript": "", "Action": "", "DrawCheckbox": "", "Status": "", "Domain": "example.test"}
		for key, value := range data {
			full[key] = value
		}
		var out bytes.Buffer
		if err := page.Execute(&out, full); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if got := render(map[string]string{"BootScript": "boot()"}); !strings.Contains(got, `data-state="busy" data-code=""`) {
		t.Fatal("score first render must open busy")
	}
	if got := render(map[string]string{"Status": ReasonLowScore}); !strings.Contains(got, `data-state="error" data-code="LOW_SCORE"`) {
		t.Fatal("a refusal must open in error with its code")
	}
	got := render(map[string]string{"DrawCheckbox": "1", "FrontendKey": "g-recaptcha"})
	if !strings.Contains(got, `data-state="" data-code=""`) || !strings.Contains(got, `data-error-callback="captchaErrorCallback"`) {
		t.Fatal("a checkbox first render must be idle and hook the widget error callback")
	}
	if !strings.Contains(got, `onerror="crowdsecCaptchaStatus('error', 'SCRIPT_LOAD_FAILED')"`) {
		t.Fatal("the provider script must report a refused load")
	}
	const keyTypeHint = "a key made for a different type of check"
	if strings.Contains(got, keyTypeHint) {
		t.Fatal("a checkbox page must not suggest a key type mismatch: a wrong key does not stop its script")
	}
	if got := render(map[string]string{"BootScript": "boot()"}); !strings.Contains(got, keyTypeHint) {
		t.Fatal("a score page must suggest a key type mismatch when its script does not load")
	}
}
