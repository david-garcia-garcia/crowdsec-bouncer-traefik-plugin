// Package captcha is the reclaim value for one named captcha Client that holds a widget and a verifier.
package captcha

import (
	"html"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
	configuration "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// msgValidateFailed is the debounced WARN when the provider cannot decide a submitted token.
const msgValidateFailed = "captcha:ServeHTTP:validate"

// Client is one published captcha widget, verifier, template, and gate. Not a Bouncer field.
type Client struct {
	Valid              bool
	siteKey            string
	gateSecret         []byte
	gateBindIP         bool
	gracePeriodSeconds int64
	// ipPasses remembers solves by client IP in Redis (captchaGateMode ip). Nil means the gate cookie.
	ipPasses            *ipPassStore
	templateContentType string
	template            *template.Template
	httpClient          *http.Client
	log                 *slog.Logger
	widget              Widget
	verifier            Verifier
	// challengeURL is custom-only; built-ins leave it empty.
	challengeURL        string
	customResourcePaths []string
	mu                  sync.Mutex
	middlewareName      string
	instanceName        string
	incarnation         string
	sessionKey          string
	closed              bool
	sleeping            bool
}

const msgCaptchaTemplateUnavailable = "crowdsec captcha template unavailable"

// msgCaptchaTemplateMarkerMissing warns that a loaded challenge template does not emit the challenge
// marker. The template still first-solves, but a leftover tab's second submit is forwarded to origin.
const msgCaptchaTemplateMarkerMissing = "crowdsec captcha template missing challenge marker"

// New fills widget, verifier, template, and gate fields. Empty provider leaves Valid false
// and stores only the logger.
// New is the only provider switch. Each named provider calls its pair function.
// enterprise is the recaptcha-enterprise construction value. Custom also stores the
// challenge URL and the asset paths the bouncer lets through.
func (c *Client) New(log *slog.Logger, httpClient *http.Client, provider, js, challengeURL, key, response, validate, validateBody, siteKey, secretKey, gateSecret string, gateBindIP bool, captchaTemplatePath string, gracePeriodSeconds int64, enterprise Enterprise) error {
	c.log = log
	c.Valid = provider != ""
	if !c.Valid {
		return nil
	}
	c.siteKey = siteKey
	c.gateSecret = []byte(gateSecret)
	c.gateBindIP = gateBindIP
	c.httpClient = httpClient
	// Pair functions return Verifier. Yaegi v0.16.1 panics if this multi-value
	// assignment receives the concrete verifier instead.
	var widget Widget
	var verifier Verifier
	switch provider {
	case configuration.CustomProvider:
		widget, verifier = pairCustom(httpClient, secretKey, js, key, response, validate, validateBody, log)
		// Challenge URL and asset paths are custom-only. The other providers have none.
		c.challengeURL = challengeURL
		c.storeCustomResourcePaths(js, challengeURL)
	case configuration.RecaptchaEnterpriseProvider:
		widget, verifier = pairEnterprise(httpClient, siteKey, enterprise)
	case configuration.EucaptchaProvider:
		widget, verifier = pairEucaptcha(httpClient, siteKey, secretKey)
	case configuration.HcaptchaProvider, configuration.RecaptchaProvider, configuration.TurnstileProvider:
		widget, verifier = pairSiteverify(httpClient, provider, secretKey, log)
	}
	c.widget = widget
	c.verifier = verifier
	challengeTemplate, contentType, err := configuration.GetTemplate(captchaTemplatePath)
	if err != nil {
		c.Valid = false
		c.gracePeriodSeconds = gracePeriodSeconds
		c.httpClient = httpClient
		// An empty path is a choice: WARN. A set path that cannot be read or parsed is a fault: ERROR.
		reason := configuration.TemplateUnavailableReason(captchaTemplatePath, err)
		if reason == "empty" {
			c.log.Warn(msgCaptchaTemplateUnavailable, "reason", reason)
		} else {
			c.log.Error(msgCaptchaTemplateUnavailable, "reason", reason)
		}
		return nil
	}
	c.template = challengeTemplate
	c.templateContentType = contentType
	c.gracePeriodSeconds = gracePeriodSeconds
	c.warnIfChallengeMarkerMissing(captchaTemplatePath)
	return nil
}

// warnIfChallengeMarkerMissing logs one WARN when the challenge template source does not name
// challengeMarkerName. Startup only; it never changes Valid. A template that cannot be re-read stays silent:
// GetTemplate already loaded it.
func (c *Client) warnIfChallengeMarkerMissing(captchaTemplatePath string) {
	//nolint:gosec
	source, err := os.ReadFile(captchaTemplatePath)
	if err != nil || strings.Contains(string(source), challengeMarkerName) {
		return
	}
	c.log.Warn(msgCaptchaTemplateMarkerMissing, "marker", challengeMarkerName+"="+challengeMarkerValue)
}

// HTTPClientForTest returns the HTTP client the captcha Client uses for its verifier. Tests only.
func (c *Client) HTTPClientForTest() *http.Client {
	return c.httpClient
}

// ServeHTTP handles captcha html page or validation.
// remediationHeader is this router's name. challengeValue and solvedValue are the already-formatted headers
// of the challenge page and of the Pass 302.
func (c *Client) ServeHTTP(rw http.ResponseWriter, req clientrequest.Request, remediationHeader, challengeValue, solvedValue string) {
	outcome, verdict, err := c.validate(req)
	// An error is the provider failing, never a wrong solve; the solver retries the challenge.
	// WARN at most once per 5 seconds so an outage does not log every submit.
	if err != nil {
		logger.Debounced(c.log, slog.LevelWarn, 5*time.Second, msgValidateFailed, "error", err, "reason", pageReason(verdict.Reason, ReasonVerifierUnavailable))
	}
	if outcome == Pass {
		logger.Trace(c.log, "captcha:ServeHTTP captcha:valid")
		c.rememberSolve(rw, req)
		writeRemediationHeader(rw, remediationHeader, solvedValue)
		rw.Header().Set("Cache-Control", "no-cache, no-store")
		http.Redirect(rw, req.Request, sameOriginLocation(req), http.StatusFound)
		return
	}
	// status is the reason the page shows: empty on a first render, set after a refusal or a provider error.
	status := ""
	if err != nil {
		status = pageReason(verdict.Reason, ReasonVerifierUnavailable)
	} else if outcome == Reject {
		status = pageReason(verdict.Reason, ReasonRejected)
		c.logReject(status, verdict.LogArgs)
	}
	// A widget without retry (score) does not run again on its own after a refusal or an error:
	// the page shows why and offers a manual retry, so a broken provider cannot loop the browser.
	bootScript := c.widget.BootScript
	if status != "" && !c.widget.RetryAfterReject {
		bootScript = ""
	}
	rw.Header().Set("Content-Type", c.templateContentType)
	rw.Header().Set("Cache-Control", "no-cache, no-store")
	writeRemediationHeader(rw, remediationHeader, challengeValue)
	rw.WriteHeader(http.StatusOK)
	err = c.template.Execute(rw, map[string]string{
		"SiteKey":      c.siteKey,
		"FrontendJS":   c.widget.ScriptURL,
		"FrontendKey":  c.widget.Class,
		"ChallengeURL": c.challengeURL,
		"BootScript":   bootScript,
		"Action":       c.widget.Action,
		"DrawCheckbox": c.widget.drawCheckbox(),
		"Status":       status,
		"Domain":       html.EscapeString(RequestDomain(req)),
	})
	if err != nil {
		c.log.Info("captcha:ServeHTTP captchaTemplateServe", "error", err)
	}
}

// RequestDomain is the host name shown on the captcha and ban pages: req.Hostname(), or "This site" when empty.
func RequestDomain(req clientrequest.Request) string {
	name := strings.TrimSpace(req.Hostname())
	if name == "" {
		return "This site"
	}
	return name
}

// rememberSolve records that this client solved the captcha, where captchaGateMode says: the client IP in
// Redis, or the gate cookie.
func (c *Client) rememberSolve(rw http.ResponseWriter, req clientrequest.Request) {
	if c.ipPasses != nil {
		c.ipPasses.remember(req.IPAddrString(), time.Now())
		return
	}
	value := mintGateValue(c.gateSecret, c.gateBindIP, req.IPAddrString(), time.Now())
	setGateCookie(rw, req, value, c.gracePeriodSeconds)
}

// GateCheck is what Check knows about a client.
type GateCheck struct {
	// Passed means that the client solved the captcha within the grace period.
	Passed bool
	// OutageAction is the configured answer (configuration.FailureAction*) when Redis could not say whether the
	// client solved the captcha. Empty when it could, and always in gate mode cookie.
	OutageAction string
	// BackingOff means that OutageAction is the backoff action: Redis was not called.
	BackingOff bool
}

// Check reports whether this client already solved the captcha. In gate mode ip it calls Redis, so a caller
// asks only when a captcha is due, and applies OutageAction when Redis could not answer.
func (c *Client) Check(req clientrequest.Request) GateCheck {
	if c.ipPasses != nil {
		check := c.ipPasses.check(req.Context(), req.IPAddrString(), time.Now())
		logger.Trace(c.log, "captcha:Check", "ip", req.IPAddrString(), "gateMode", configuration.CaptchaGateModeIP,
			"pass", check.Passed, "outageAction", check.OutageAction)
		return check
	}
	return GateCheck{Passed: c.CheckCookie(req)}
}

// CheckCookie reports whether the request carries a valid gate cookie. It never leaves the process: gate
// mode ip has no cookie, so it is false there.
func (c *Client) CheckCookie(req clientrequest.Request) bool {
	if c.ipPasses != nil {
		return false
	}
	passed := validateGateValue(c.gateSecret, c.gateBindIP, req.IPAddrString(), gateCookieValue(req.Request), time.Now(), c.gracePeriodSeconds)
	logger.Trace(c.log, "captcha:Check", "ip", req.IPAddrString(), "gateMode", configuration.CaptchaGateModeCookie, "pass", passed)
	return passed
}

// IsCustomResourceRequest reports whether the request path is an exact configured widget asset.
func (c *Client) IsCustomResourceRequest(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	requestPath := r.URL.Path
	for _, resourcePath := range c.customResourcePaths {
		if requestPath == resourcePath {
			return true
		}
	}
	return false
}

// challengeMarkerName is the hidden field that marks a CrowdSec challenge form.
// Shipped challenge pages emit the same name. Not a Config key.
const challengeMarkerName = "crowdsec_captcha_challenge"

// challengeMarkerValue is the only marker value that counts as a CrowdSec challenge POST.
const challengeMarkerValue = "v1"

// HasChallengeMarker reports whether this POST carries challenge marker crowdsec_captcha_challenge=v1.
// Its caller may still forward the request, so it never consumes the body: a POST that
// does not carry the marker reaches origin intact. Validate uses
// readFieldFromRequest instead, which is free to consume the body.
func (*Client) HasChallengeMarker(r *http.Request) bool {
	if r == nil || r.Method != http.MethodPost {
		return false
	}
	// Something upstream already parsed the form; rereading Body would find nothing.
	if r.PostForm != nil {
		return r.PostForm.Get(challengeMarkerName) == challengeMarkerValue
	}
	// A declared body over the cap is origin traffic; do not buffer it to hunt for the challenge marker.
	if r.ContentLength > captchaFormMaxBytes {
		return false
	}
	body, withinCap := peekCaptchaFormBody(r)
	if !withinCap {
		return false
	}
	return formFieldValue(r.Header.Get("Content-Type"), body, challengeMarkerName) == challengeMarkerValue
}

// WriteFormRedirect answers a captcha form with a 302 to the same path and query. It does not validate the
// form and sets no gate cookie. headerValue is the already-formatted header, as in ServeHTTP.
func (c *Client) WriteFormRedirect(rw http.ResponseWriter, req clientrequest.Request, remediationHeader, headerValue string) {
	writeRemediationHeader(rw, remediationHeader, headerValue)
	rw.Header().Set("Cache-Control", "no-cache, no-store")
	http.Redirect(rw, req.Request, sameOriginLocation(req), http.StatusFound)
}

// sameOriginLocation is the Location of a captcha redirect: the path and query of the request, never another host.
// A browser reads a value that starts with "//" as a host, so the leading slashes become one.
func sameOriginLocation(req clientrequest.Request) string {
	return "/" + strings.TrimLeft(req.OriginFormURI(), "/")
}

// writeRemediationHeader sets this router's captcha-kind header when a name is configured.
func writeRemediationHeader(rw http.ResponseWriter, name, value string) {
	if name == "" {
		return
	}
	rw.Header().Set(name, value)
}

// storeCustomResourcePaths keeps exact browser asset paths for custom-provider passthrough.
func (c *Client) storeCustomResourcePaths(jsURL, challengeURL string) {
	c.customResourcePaths = nil
	for _, rawURL := range []string{jsURL, challengeURL} {
		resourcePath := configuration.CustomCaptchaResourcePath(rawURL)
		if resourcePath == "" {
			continue
		}
		c.customResourcePaths = append(c.customResourcePaths, resourcePath)
	}
}

// Close releases idle siteverify HTTP and the Redis client of gate mode ip. Safe to call more than once.
func (c *Client) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.sleeping = false
	httpClient := c.httpClient
	c.mu.Unlock()
	if httpClient != nil {
		httpClient.CloseIdleConnections()
	}
	c.ipPasses.close()
	c.log.Info("crowdsec captcha instance closed", "incarnation", c.incarnation, "reason", "closed")
}

// Sleep logs DEBUG. Captcha has no ticker.
func (c *Client) Sleep() {
	c.mu.Lock()
	if c.closed || c.sleeping {
		c.mu.Unlock()
		return
	}
	c.sleeping = true
	c.mu.Unlock()
	c.log.Debug("crowdsec captcha instance sleeping", "incarnation", c.incarnation, "reason", "sleeping")
}

// Wake logs DEBUG after Sleep. Captcha has no ticker.
func (c *Client) Wake() {
	c.mu.Lock()
	if c.closed || !c.sleeping {
		c.mu.Unlock()
		return
	}
	c.sleeping = false
	c.mu.Unlock()
	c.log.Debug("crowdsec captcha instance waking", "incarnation", c.incarnation, "reason", "waking")
}

// Incarnation is unique per Client create.
func (c *Client) Incarnation() string {
	if c == nil {
		return ""
	}
	return c.incarnation
}

// bindIdentity records the middleware name and reclaim key the first time Open binds this Client.
func (c *Client) bindIdentity(middlewareName, bindKey string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.middlewareName == "" {
		c.middlewareName = middlewareName
	}
	if c.sessionKey == "" {
		c.sessionKey = bindKey
	}
}

// Validate classifies the challenge request as None, Pass, or Reject.
// Empty token is None and does not call the verifier. Error is the error return.
func (c *Client) Validate(req clientrequest.Request) (Outcome, error) {
	outcome, _, err := c.validate(req)
	return outcome, err
}

// validate is Validate with the verifier's Verdict, so ServeHTTP can show and log the reason.
func (c *Client) validate(req clientrequest.Request) (Outcome, Verdict, error) {
	if req.Method != http.MethodPost {
		logger.Trace(c.log, "captcha:Validate invalid method", "method", req.Method)
		return None, Verdict{}, nil
	}
	token := readFieldFromRequest(req.Request, c.widget.TokenField)
	if token == "" {
		logger.Trace(c.log, "captcha:Validate no captcha response found in request")
		return None, Verdict{}, nil
	}
	verdict, err := c.verifier.Pass(token, req.IPAddrString(), req.UserAgent())
	if err != nil {
		c.log.Debug("captcha:Validate", "error", err)
		return None, verdict, err
	}
	if verdict.Passed {
		return Pass, verdict, nil
	}
	return Reject, verdict, nil
}

// msgRejected prefixes the debounced log line of a refused token; the reason completes the key,
// so one reason flooding the log does not hide another.
const msgRejected = "captcha:ServeHTTP:rejected"

// configurationReasons are refusals the site owner has to fix. They log at WARN; the rest at INFO.
//
//nolint:gochecknoglobals
var configurationReasons = map[string]bool{
	ReasonActionMismatch: true,
	ReasonKeyMismatch:    true,
	ReasonDomainMismatch: true,
	ReasonSecretInvalid:  true,
	ReasonVerifierConfig: true,
}

// logReject logs a refused token at most once per 5 seconds per reason.
func (c *Client) logReject(reason string, logArgs []any) {
	level := slog.LevelInfo
	if configurationReasons[reason] {
		level = slog.LevelWarn
	}
	args := append([]any{"reason", reason}, logArgs...)
	logger.Debounced(c.log, level, 5*time.Second, msgRejected+":"+reason, args...)
}

// pageReasons is every reason a challenge page may show.
//
//nolint:gochecknoglobals
var pageReasons = map[string]bool{
	ReasonLowScore:            true,
	ReasonActionMismatch:      true,
	ReasonExpired:             true,
	ReasonDupe:                true,
	ReasonInvalidToken:        true,
	ReasonBrowserError:        true,
	ReasonKeyMismatch:         true,
	ReasonDomainMismatch:      true,
	ReasonSecretInvalid:       true,
	ReasonVerifierConfig:      true,
	ReasonVerifierUnavailable: true,
	ReasonRejected:            true,
}

// pageReason is reason when it is one the page knows, else fallback. The template is text/template,
// so only these fixed tokens may reach it.
func pageReason(reason, fallback string) string {
	if pageReasons[reason] {
		return reason
	}
	return fallback
}
