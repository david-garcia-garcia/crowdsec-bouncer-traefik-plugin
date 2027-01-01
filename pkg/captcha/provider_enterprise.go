package captcha

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
)

const (
	enterpriseScriptURL            = "https://www.google.com/recaptcha/enterprise.js"
	enterpriseCheckboxClass        = "g-recaptcha"
	recaptchaResponseField         = "g-recaptcha-response"
	enterpriseAssessmentsURLPrefix = "https://recaptchaenterprise.googleapis.com/v1/projects/"
	enterpriseAPIKeyHeader         = "X-Goog-Api-Key" //nolint:gosec // header name, not a credential
	enterpriseResponseBodyLimit    = 64 << 10
)

// Enterprise is the recaptcha-enterprise knobs Client.New switches on with the provider name.
type Enterprise struct {
	Action    string
	APIKey    string
	KeyType   string
	MinScore  string
	ProjectID string
	// ScoreDelayMilliseconds is how long a score page waits, once Google's script is ready, before execute.
	ScoreDelayMilliseconds int64
}

// pairEnterprise builds the recaptcha-enterprise widget and enterprise verifier.
//
//nolint:ireturn // Yaegi v0.16.1 panics when New assigns a concrete verifier in one multi-value assignment.
func pairEnterprise(httpClient *http.Client, siteKey string, enterprise Enterprise) (Widget, Verifier) {
	action := strings.TrimSpace(enterprise.Action)
	minScore := parseEnterpriseMinScore(enterprise.MinScore)
	verifier := newEnterpriseVerifier(httpClient, enterprise.ProjectID, enterprise.APIKey, siteKey, action, minScore)
	if enterprise.KeyType == configuration.CaptchaEnterpriseKeyTypeScore {
		return enterpriseScoreWidget(siteKey, action, enterprise.ScoreDelayMilliseconds), verifier
	}
	return enterpriseCheckboxWidget(action), verifier
}

// parseEnterpriseMinScore reads a configured minimum; empty or invalid is unset (0).
func parseEnterpriseMinScore(raw string) float64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	parsed, err := strconv.ParseFloat(trimmed, 64)
	if err != nil {
		return 0
	}
	return parsed
}

// enterpriseCheckboxWidget loads enterprise.js with a g-recaptcha checkbox and retry.
func enterpriseCheckboxWidget(action string) Widget {
	return Widget{
		ScriptURL:        enterpriseScriptURL,
		Class:            enterpriseCheckboxClass,
		TokenField:       recaptchaResponseField,
		Action:           action,
		RetryAfterReject: true,
	}
}

// enterpriseScoreWidget loads enterprise.js?render=siteKey with a fixed execute boot and no retry.
func enterpriseScoreWidget(siteKey, action string, delayMilliseconds int64) Widget {
	return Widget{
		ScriptURL:        enterpriseScriptURL + "?render=" + siteKey,
		TokenField:       recaptchaResponseField,
		Action:           action,
		BootScript:       scoreBootScript(siteKey, action, delayMilliseconds),
		RetryAfterReject: false,
	}
}

// scoreBootLoadLimitMilliseconds is how long the boot waits for grecaptcha.enterprise before it reports
// SCRIPT_LOAD_FAILED. The stock page reports a refused script at once through the script tag's onerror;
// this limit covers templates without that hook.
const scoreBootLoadLimitMilliseconds = 15000

// scoreBootExecuteLimitMilliseconds is how long ready plus execute may take before EXECUTE_TIMEOUT.
const scoreBootExecuteLimitMilliseconds = 15000

// scoreBootTemplate is the fixed score-key boot. It waits until the library exists, waits the
// configured delay, then runs ready and execute, writes the token, and submits the form.
// Every way it can stop is reported through window.crowdsecCaptchaStatus when the page defines it:
// SCRIPT_LOAD_FAILED (library never appeared), EXECUTE_FAILED (execute threw or rejected: an unknown
// key, or a domain the key does not allow), and EXECUTE_TIMEOUT. It does nothing more once the page
// has set window.crowdsecCaptchaFailed (the stock page sets it when Google refuses the script).
// captcha.html loads the vendor script with async defer, so grecaptcha may not exist yet.
const scoreBootTemplate = `(function () {
  var siteKey = __SITE_KEY__, action = __ACTION__, delay = __DELAY__;
  var started = Date.now(), finished = false;
  function status(state, code) {
    if (typeof window.crowdsecCaptchaStatus === "function") { window.crowdsecCaptchaStatus(state, code); }
  }
  function stopped() { return finished || window.crowdsecCaptchaFailed === true; }
  function fail(code) {
    if (stopped()) { return; }
    finished = true;
    status("error", code);
  }
  function submit(token) {
    if (stopped()) { return; }
    finished = true;
    status("busy", "VERIFYING");
    document.getElementById("g-recaptcha-response").value = token;
    document.getElementById("captcha-form").submit();
  }
  function execute() {
    if (stopped()) { return; }
    var timer = setTimeout(function () { fail("EXECUTE_TIMEOUT"); }, __EXECUTE_LIMIT__);
    grecaptcha.enterprise.ready(function () {
      var pending;
      try {
        pending = grecaptcha.enterprise.execute(siteKey, { action: action });
      } catch (e) {
        clearTimeout(timer);
        fail("EXECUTE_FAILED");
        return;
      }
      pending.then(function (token) {
        clearTimeout(timer);
        submit(token);
      }, function () {
        clearTimeout(timer);
        fail("EXECUTE_FAILED");
      });
    });
  }
  (function wait() {
    if (stopped()) { return; }
    if (window.grecaptcha && window.grecaptcha.enterprise && window.grecaptcha.enterprise.ready) {
      setTimeout(execute, delay);
      return;
    }
    if (Date.now() - started > __LOAD_LIMIT__) {
      fail("SCRIPT_LOAD_FAILED");
      return;
    }
    setTimeout(wait, 50);
  })();
})();`

// scoreBootScript fills scoreBootTemplate with the JSON-quoted site key and action and the delay.
func scoreBootScript(siteKey, action string, delayMilliseconds int64) string {
	if delayMilliseconds < 0 {
		delayMilliseconds = 0
	}
	return strings.NewReplacer(
		"__SITE_KEY__", quoteJSString(siteKey),
		"__ACTION__", quoteJSString(action),
		"__DELAY__", strconv.FormatInt(delayMilliseconds, 10),
		"__EXECUTE_LIMIT__", strconv.Itoa(scoreBootExecuteLimitMilliseconds),
		"__LOAD_LIMIT__", strconv.Itoa(scoreBootLoadLimitMilliseconds),
	).Replace(scoreBootTemplate)
}

// quoteJSString JSON-quotes value so it is safe inside the fixed boot script.
// json.Marshal escapes <, >, and & so the value cannot close the surrounding script element.
func quoteJSString(value string) string {
	quoted, err := json.Marshal(value)
	if err != nil {
		return `""`
	}
	return string(quoted)
}

// enterpriseVerifier POSTs a solver token to reCAPTCHA Enterprise assessments.
type enterpriseVerifier struct {
	httpClient *http.Client
	projectID  string
	apiKey     string
	siteKey    string
	action     string
	minScore   float64
}

// newEnterpriseVerifier stores the Cloud assessments URL knobs and pass thresholds.
func newEnterpriseVerifier(httpClient *http.Client, projectID, apiKey, siteKey, action string, minScore float64) *enterpriseVerifier {
	return &enterpriseVerifier{
		httpClient: httpClient,
		projectID:  projectID,
		apiKey:     apiKey,
		siteKey:    siteKey,
		action:     action,
		minScore:   minScore,
	}
}

// enterpriseAssessmentEvent is the reCAPTCHA Enterprise request event object.
type enterpriseAssessmentEvent struct {
	Token          string `json:"token"`
	SiteKey        string `json:"siteKey"`
	UserIPAddress  string `json:"userIpAddress,omitempty"`
	ExpectedAction string `json:"expectedAction,omitempty"`
}

// enterpriseAssessmentRequest is the reCAPTCHA Enterprise assessments POST body.
type enterpriseAssessmentRequest struct {
	Event enterpriseAssessmentEvent `json:"event"`
}

// enterpriseTokenProperties is the Assessment tokenProperties object.
type enterpriseTokenProperties struct {
	Valid         bool   `json:"valid"`
	InvalidReason string `json:"invalidReason"`
	Action        string `json:"action"`
	Hostname      string `json:"hostname"`
}

// enterpriseRiskAnalysis is the Assessment riskAnalysis object.
type enterpriseRiskAnalysis struct {
	Score float64 `json:"score"`
}

// enterpriseAssessmentResponse is a successful Assessment body.
type enterpriseAssessmentResponse struct {
	TokenProperties *enterpriseTokenProperties `json:"tokenProperties"`
	RiskAnalysis    *enterpriseRiskAnalysis    `json:"riskAnalysis"`
}

// enterpriseInvalidReasons maps tokenProperties.invalidReason to the page reason.
// A value not listed here, INVALID_REASON_UNSPECIFIED and UNKNOWN_INVALID_REASON included, is REJECTED.
//
//nolint:gochecknoglobals
var enterpriseInvalidReasons = map[string]string{
	"MALFORMED":         ReasonInvalidToken,
	"MISSING":           ReasonInvalidToken,
	"EXPIRED":           ReasonExpired,
	"DUPE":              ReasonDupe,
	"BROWSER_ERROR":     ReasonBrowserError,
	"KEY_MISMATCH":      ReasonKeyMismatch,
	"DOMAIN_MISMATCH":   ReasonDomainMismatch,
	"UNEXPECTED_ACTION": ReasonActionMismatch,
}

// assessmentsURL is the Cloud assessments create URL for this project.
func (v *enterpriseVerifier) assessmentsURL() string {
	return enterpriseAssessmentsURLPrefix + v.projectID + "/assessments"
}

// Pass POSTs token to reCAPTCHA Enterprise and applies valid, then action, then score.
// userAgent is unused; Enterprise does not send it.
// A 4xx from Google is the bouncer's own request refused (API key, project, permissions): VERIFIER_CONFIG.
// Transport, 5xx, and an unreadable body are VERIFIER_UNAVAILABLE.
func (v *enterpriseVerifier) Pass(token, remoteIP, userAgent string) (Verdict, error) {
	_ = userAgent
	event := enterpriseAssessmentEvent{Token: token, SiteKey: v.siteKey}
	if remoteIP != "" {
		event.UserIPAddress = remoteIP
	}
	if v.action != "" {
		event.ExpectedAction = v.action
	}
	payload, err := json.Marshal(enterpriseAssessmentRequest{Event: event})
	if err != nil {
		return failVerdict(ReasonVerifierUnavailable), err
	}
	req, err := http.NewRequest(http.MethodPost, v.assessmentsURL(), bytes.NewReader(payload))
	if err != nil {
		return failVerdict(ReasonVerifierConfig), err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(enterpriseAPIKeyHeader, v.apiKey)
	res, err := v.httpClient.Do(req)
	if err != nil {
		return failVerdict(ReasonVerifierUnavailable), err
	}
	defer func() {
		_ = res.Body.Close()
	}()
	if res.StatusCode >= 400 && res.StatusCode <= 499 {
		return failVerdict(ReasonVerifierConfig), fmt.Errorf("enterprise: status %d", res.StatusCode)
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return failVerdict(ReasonVerifierUnavailable), fmt.Errorf("enterprise: status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, enterpriseResponseBodyLimit+1))
	if err != nil {
		return failVerdict(ReasonVerifierUnavailable), err
	}
	if len(body) > enterpriseResponseBodyLimit {
		return failVerdict(ReasonVerifierUnavailable), errors.New("enterprise: response body too large")
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return failVerdict(ReasonVerifierUnavailable), errors.New("enterprise: empty body")
	}
	var parsed enterpriseAssessmentResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return failVerdict(ReasonVerifierUnavailable), err
	}
	if parsed.TokenProperties == nil {
		return failVerdict(ReasonVerifierUnavailable), errors.New("enterprise: missing tokenProperties")
	}
	return v.passOrder(parsed.TokenProperties, parsed.RiskAnalysis), nil
}

// passOrder is valid, then action when configured, then score when a minimum is set.
// A refusal carries Google's invalidReason, the token's action and host name, and the score for the log.
func (v *enterpriseVerifier) passOrder(props *enterpriseTokenProperties, risk *enterpriseRiskAnalysis) Verdict {
	score := 0.0
	if risk != nil {
		score = risk.Score
	}
	if !props.Valid {
		reason, known := enterpriseInvalidReasons[props.InvalidReason]
		if !known {
			reason = ReasonRejected
		}
		return rejectVerdict(reason, "invalidReason", props.InvalidReason, "hostname", props.Hostname)
	}
	if v.action != "" && !strings.EqualFold(props.Action, v.action) {
		return rejectVerdict(ReasonActionMismatch, "action", props.Action, "expectedAction", v.action, "hostname", props.Hostname)
	}
	if v.minScore > 0 && score < v.minScore {
		return rejectVerdict(ReasonLowScore, "score", score, "minScore", v.minScore, "action", props.Action, "hostname", props.Hostname)
	}
	return passVerdict()
}
