package bouncer

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
	configuration "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/failurecause"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
)

// legAppsec names the AppSec leg in client-body logs.
const legAppsec = "appsec"

// originAppsec is the usage-metrics origin of a remediation an AppSec verdict decided.
const originAppsec = "appsec"

// crowdsecChallengeCallbackPrefix is the CrowdSec 1.8 bot-detection script and submit path prefix.
// AppSec must answer these paths: an unanswered result is 404, never origin, and a relay here is not a new drop.
const crowdsecChallengeCallbackPrefix = "/crowdsec-internal/challenge/"

// serveAppSec reports whether AppSec or a captcha rule wrote the response.
// A cleared captcha gate or a widget asset did not write. False means ServeHTTP calls next.
// When AppSec is in use and nothing wrote, the challenge prefix gets 404 so origin is not called.
func (b *Bouncer) serveAppSec(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch) bool {
	if b.answerAppSec(rw, req, states, match) {
		return true
	}
	// Nothing answered (allow, failure- or backoff-action passthrough, a cleared captcha gate, or an observed verdict):
	// the challenge prefix still must not reach origin.
	if !match.SkipAppsec && b.appsecLeg.subscribed && isCrowdsecChallengeCallbackPath(req.URL.Path) {
		b.setRemediationHeader(rw, states, headerKindError, headerReasonChallengeUnanswered, "")
		writeNoStoreError(rw, "404 page not found", http.StatusNotFound)
		return true
	}
	return false
}

// answerAppSec runs the captcha rule or AppSec for this request. True means the response was written.
func (b *Bouncer) answerAppSec(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch) bool {
	if match.CaptchaName != "" {
		return b.applyCaptchaRuleServeHTTP(rw, req, states, match)
	}
	if b.appsecLeg.skips(states, match.SkipAppsec) {
		return false
	}
	if b.applyAppsecServeHTTP(rw, req, states, match) {
		return true
	}
	// AppSec judged this request alone. A captcha form POST it let through is
	// still the answer to an earlier captcha, so the gate validates it. A leg that observes validates no form.
	return !states.observes() && b.isCaptchaFormAnswer(req) && b.serveAppsecCaptchaGate(rw, req, states, match)
}

// applyAppsecServeHTTP runs this router's AppSec check.
// True means the response was written. A missing client uses the AppSec failure action.
// A query that must not continue writes that remediation. False means the caller may continue.
func (b *Bouncer) applyAppsecServeHTTP(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch) bool {
	appsecClient := b.loadedAppSec()
	if appsecClient == nil {
		states.setFailure(&b.appsecLeg, failurecause.NoInstance)
		return b.applyAppsecFailureAction(rw, req, states, match)
	}
	decision, err := appsecClient.Query(req, appsec.Policy{FailureAction: b.appsecFailureAction, TransactionID: b.traceID(req)}, http.NewResponseController(rw))
	if err != nil {
		return b.answerAppsecQueryError(rw, req, states, match, decision, err, appsecClient.BodyReadTimeout())
	}
	return b.answerAppsecVerdict(rw, req, states, match, decision)
}

// applyAppsecFailureAction applies this router's AppSec failure action when no AppSec client is published.
// A listener failure does not come here: Query applies the action and answerAppsecQueryError writes its result.
// False means the response was not written, and the caller may continue.
func (b *Bouncer) applyAppsecFailureAction(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch) bool {
	switch b.appsecFailureAction {
	case configuration.FailureActionPassthrough:
		return false
	case configuration.FailureActionCaptcha:
		return b.captchaAppsecFailure(rw, req, states, match)
	default:
		return b.banAppsecFailure(rw, req, states, match)
	}
}

// answerAppsecQueryError writes the response for an error from Query.
// Query already applied the failure action: passthrough is not an error, captcha is ErrFailureCaptcha,
// and every other error is a ban. A gate skip uses this router's backoff action instead.
// A client that left, sent a broken body, or did not send its body within
// appsecBodyReadTimeout is not a ban. False means nothing was written.
func (b *Bouncer) answerAppsecQueryError(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch, decision *appsec.Response, err error, bodyReadTimeout time.Duration) bool {
	switch {
	case errors.Is(err, appsec.ErrGateSkip):
		// The admission gate is backing off: AppSec was not called and FailureAction does not apply.
		states.set(&b.appsecLeg, legStateBackoff)
		return b.applyBackOffAction(rw, req, states, match, b.appsecBackOffAction, configuration.ReasonAPPSEC, headerReasonAppsecBackoff, lapi.OriginPluginAppsecFailure)
	case errors.Is(err, appsec.ErrBodyReadTimeout):
		b.handleBodyReadTimeoutServeHTTP(rw, req, states, legAppsec, msgAppsecBodyReadTimeout, bodyReadTimeout)
		return true
	case errors.Is(err, appsec.ErrServerReadTimeout):
		b.handleServerReadTimeoutServeHTTP(rw, req, states, legAppsec)
		return true
	case errors.Is(err, appsec.ErrClientDisconnected):
		b.handleClientDisconnectedServeHTTP(rw, req, states, legAppsec)
		return true
	case errors.Is(err, appsec.ErrClientBodyRead):
		b.handleClientBodyReadServeHTTP(rw, req, states, legAppsec, err)
		return true
	case errors.Is(err, appsec.ErrFailureCaptcha):
		states.setFailure(&b.appsecLeg, appsecFailureCause(decision))
		return b.captchaAppsecFailure(rw, req, states, match)
	default:
		b.log.Debug("applyAppsecServeHTTP", "ip", req.IPAddrString(), "isWaf", true, "error", err)
		states.setFailure(&b.appsecLeg, appsecFailureCause(decision))
		return b.banAppsecFailure(rw, req, states, match)
	}
}

// appsecFailureCause is the cause that came with an error from Query. Every error of a listener that gave no
// verdict has one; the fallback only keeps an error without it from leaving an empty member.
func appsecFailureCause(decision *appsec.Response) string {
	if decision == nil || decision.FailureCause == "" {
		return failurecause.Down
	}
	return decision.FailureCause
}

// captchaAppsecFailure serves the captcha gate for the AppSec failure action.
// False means a widget asset, a cleared gate, or a bypassCaptcha rule, and the caller continues.
func (b *Bouncer) captchaAppsecFailure(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch) bool {
	if b.bypassesCaptcha(req, match) {
		return false
	}
	return b.handleCaptchaKindServeHTTP(rw, req, states, configuration.ReasonAPPSEC, headerReasonAppsecFailure, lapi.OriginPluginAppsecFailure)
}

// banAppsecFailure writes the ban for an AppSec failure. When a captcha action rule also matched, it warns that the rule lost.
// False means that the leg observes.
func (b *Bouncer) banAppsecFailure(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch) bool {
	return b.banWarnCaptchaRule(rw, req, states, match, configuration.ReasonAPPSEC, headerReasonAppsecFailure, lapi.OriginPluginAppsecFailure)
}

// isCrowdsecChallengeCallbackPath reports script and submit paths under /crowdsec-internal/challenge/.
func isCrowdsecChallengeCallbackPath(path string) bool {
	return strings.HasPrefix(path, crowdsecChallengeCallbackPrefix)
}
