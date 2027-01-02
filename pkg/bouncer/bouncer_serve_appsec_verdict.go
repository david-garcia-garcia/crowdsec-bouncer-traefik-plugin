package bouncer

import (
	"net/http"
	"strings"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
	configuration "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/wafhop"
)

// answerAppsecVerdict writes the response for the verdict Query returned.
// True means the response was written. False means allow, a captcha or challenge verdict
// that a matched captcha action rule answers instead, or a captcha verdict on a request
// a bypassCaptcha rule matched, or a leg that observes, and the caller may continue.
func (b *Bouncer) answerAppsecVerdict(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch, decision *appsec.Response) bool {
	if decision == nil || decision.Action == "" || decision.Action == appsec.ActionAllow {
		if decision != nil && decision.FailureCause != "" {
			states.setFailure(&b.appsecLeg, decision.FailureCause)
			return false
		}
		states.set(&b.appsecLeg, legStateOK)
		return false
	}
	states.set(&b.appsecLeg, legStateBlock)
	switch decision.Action {
	case appsec.ActionBan:
		b.warnCaptchaSuperseded(req, states, match)
		return b.handleBanStatusServeHTTP(rw, req, states, configuration.ReasonAPPSEC, headerReasonAppsec, originAppsec, b.appsecBanStatusCode(decision))
	case appsec.ActionCaptcha:
		// CrowdSec sends captcha without a page: the bouncer renders its own captcha.
		if match.CaptchaName != "" {
			return false
		}
		return b.serveAppsecCaptchaGate(rw, req, states, match)
	case appsec.ActionChallenge:
		if decision.UserBodyContent == "" {
			return b.banAppsecVerdict(rw, req, states, match, headerReasonAppsecChallengeEmpty)
		}
		if match.CaptchaName != "" {
			return false
		}
	default:
		// An action this bouncer cannot render, with no page to relay, must not become an empty page.
		if decision.UserBodyContent == "" {
			return b.banAppsecVerdict(rw, req, states, match, headerReasonAppsecActionEmpty)
		}
	}
	// A challenge, or an unknown action, that carries a page: relay it.
	return b.handleAppsecResponseServeHTTP(rw, req, states, decision)
}

// banAppsecVerdict writes a ban an AppSec verdict decided, with bouncerRemediationStatusCode.
// When a captcha action rule also matched, it warns that the rule lost.
// False means that the leg observes.
func (b *Bouncer) banAppsecVerdict(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch, headerReason string) bool {
	return b.banWarnCaptchaRule(rw, req, states, match, configuration.ReasonAPPSEC, headerReason, originAppsec)
}

// appsecBanStatusCode is the client status for an AppSec ban.
// CrowdSec always sends http_status on a ban: 429 for RateLimit(), the SetReturnCode() or
// user_blocked_http_code value, else 403. A value from 200 to 599 is relayed as is.
// Zero, missing, or out-of-range values keep bouncerRemediationStatusCode.
func (b *Bouncer) appsecBanStatusCode(decision *appsec.Response) int {
	if decision.HTTPStatus >= http.StatusOK && decision.HTTPStatus <= 599 {
		return decision.HTTPStatus
	}
	return b.remediationStatusCode
}

// handleAppsecResponseServeHTTP writes a structured AppSec envelope (challenge HTML, cookies, headers) to the client,
// or 499 when the client left. False means that the leg observes, and nothing is written. A challenge answer
// under the challenge prefix is relayed in every mode: it is CrowdSec's own script or submit result.
func (b *Bouncer) handleAppsecResponseServeHTTP(rw http.ResponseWriter, req clientrequest.Request, states *legStates, decision *appsec.Response) bool {
	isChallengeCallback := isCrowdsecChallengeCallbackPath(req.URL.Path)
	headerKind, headerReason := appsecRelayVerdict(decision.Action)
	if !(isChallengeCallback && decision.Action == appsec.ActionChallenge) && states.observe(headerKind, headerReason, "") {
		return false
	}
	// Challenge scripts and submit are the same solve as the page; do not count them as extra drops.
	if !isChallengeCallback {
		b.recordDropped(req, originAppsec, "")
	}

	if req.Context().Err() != nil {
		b.setRemediationHeader(rw, states, headerKind, headerReason, "")
		answerPageClientGone(rw, req)
		return true
	}

	// A relayed page is not cacheable by default; a Cache-Control in user_headers replaces this
	// (CrowdSec marks the static challenge scripts public, max-age=3600).
	rw.Header().Set("Cache-Control", "no-cache, no-store")
	// Copy AppSec-supplied headers, skipping hop-by-hop names and Set-Cookie (cookies have their own field).
	for name, values := range decision.UserHeaders {
		if wafhop.IsHopByHopHeader(name) || strings.EqualFold(name, "Set-Cookie") {
			continue
		}
		rw.Header()[http.CanonicalHeaderKey(name)] = values
	}
	// Each AppSec cookie is its own Set-Cookie; under https it gets Secure when it lacks it.
	secure := req.Scheme() == "https"
	for _, cookie := range decision.UserCookies {
		rw.Header().Add("Set-Cookie", relayedAppsecCookie(cookie, secure))
	}
	b.setRemediationHeader(rw, states, headerKind, headerReason, "")
	if rw.Header().Get("Content-Type") == "" && b.banTemplateContentType != "" {
		rw.Header().Set("Content-Type", b.banTemplateContentType)
	}

	status := decision.HTTPStatus
	if status == 0 {
		status = http.StatusOK
	}
	if status < 100 || status > 999 {
		status = b.remediationStatusCode
	}

	rw.WriteHeader(status)

	if req.Method == http.MethodHead || decision.UserBodyContent == "" {
		return true
	}
	if _, err := rw.Write([]byte(decision.UserBodyContent)); err != nil { //nolint:gosec // G705 the body is the page CrowdSec AppSec asks to serve
		if pageWriteClientGone(rw, req, err) {
			return true
		}
		b.log.Warn("handleAppsecResponseServeHTTP could not write appsec response", "ip", req.IPAddrString(), "error", err)
	}
	return true
}

// relayedAppsecCookie is the Set-Cookie value relayed for one AppSec user_cookies entry.
// When secure is true and the entry has no Secure attribute, "; Secure" is appended.
// Nothing else in the entry is rewritten, and Secure is never removed.
func relayedAppsecCookie(entry string, secure bool) string {
	if !secure || strings.TrimSpace(entry) == "" || hasSecureCookieAttribute(entry) {
		return entry
	}
	return strings.TrimRight(entry, " \t;") + "; Secure"
}

// hasSecureCookieAttribute reports whether a Set-Cookie value carries the Secure attribute.
// Per RFC 6265 section 5.2, each segment after the first is an attribute whose name is the text
// before its first "=", trimmed and matched case-insensitively. The cookie value and attribute
// values do not count.
func hasSecureCookieAttribute(entry string) bool {
	segments := strings.Split(entry, ";")
	for _, attribute := range segments[1:] {
		name, _, _ := strings.Cut(attribute, "=")
		if strings.EqualFold(strings.Trim(name, " \t"), "Secure") {
			return true
		}
	}
	return false
}
