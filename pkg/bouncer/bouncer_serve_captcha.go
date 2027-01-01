package bouncer

import (
	"net/http"

	captcha "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/captcha"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
	configuration "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

const msgCaptchaUnsubscribed = "crowdsec bouncer captcha unsubscribed"

// usableCaptcha is this router's captcha client when it can serve the gate: subscribed, published, and Valid.
// Nil means a captcha here is a downgrade ban.
func (b *Bouncer) usableCaptcha() *captcha.Client {
	if !b.captchaLeg.subscribed {
		return nil
	}
	captchaClient := b.loadedCaptcha()
	if captchaClient == nil || !captchaClient.Valid {
		return nil
	}
	return captchaClient
}

// isCaptchaFormAnswer reports whether req is a challenge-form POST this router's captcha gate can answer.
func (b *Bouncer) isCaptchaFormAnswer(req clientrequest.Request) bool {
	captchaClient := b.usableCaptcha()
	return captchaClient != nil && captchaClient.HasChallengeMarker(req.Request)
}

// redirectLeftoverCaptchaForm answers a captcha form that no step answered, on a router where something
// observes, with a 302 to the same path: the visitor opened the page before the router observed. Nothing
// validates the form, and it never reaches next. A body without Content-Length is not read for the marker.
func (b *Bouncer) redirectLeftoverCaptchaForm(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch) bool {
	if !b.observed.any() || req.ContentLength <= 0 || match.BypassCaptchaName != "" {
		return false
	}
	captchaClient := b.usableCaptcha()
	if captchaClient == nil || !captchaClient.HasChallengeMarker(req.Request) {
		return false
	}
	captchaClient.WriteFormRedirect(rw, req, b.remediationCustomHeader, states.appendTo(headerValueCaptchaUnchecked))
	return true
}

// applyCaptchaRuleServeHTTP queries AppSec unless this rule skips it, then serves the captcha gate when AppSec did not write.
// The rule is no part of the AppSec leg: it observes with bouncerObserveOnly alone.
// False means the gate did not write, and the request continues.
func (b *Bouncer) applyCaptchaRuleServeHTTP(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch) bool {
	if !b.appsecLeg.skips(states, match.SkipAppsec) && b.applyAppsecServeHTTP(rw, req, states, match) {
		return true
	}
	states.startStep(b.observed.global)
	return b.handleRemediationServeHTTP(rw, req, states, decisionscope.CaptchaValue, lapi.OriginPluginRules(match.CaptchaName))
}

// bypassesCaptcha reports whether a bypassCaptcha action rule matched, so this request gets no captcha.
// A caller that would serve the captcha gate returns false instead, as for a cleared gate: nothing is
// written and the request continues. TRACE only: the condition is client-driven.
func (b *Bouncer) bypassesCaptcha(req clientrequest.Request, match httprule.ActionMatch) bool {
	if match.BypassCaptchaName == "" {
		return false
	}
	logger.Trace(b.log, "bypassCaptcha", "ip", req.IPAddrString(), "name", match.BypassCaptchaName)
	return true
}

// captchaUnlessBypassed serves this router's captcha gate for a failure or backoff action, unless a
// bypassCaptcha rule matched. banReason is the ban template reason on a downgrade, headerReason labels
// the page. False means a bypassCaptcha rule, a widget asset, or a cleared gate, and the caller continues.
func (b *Bouncer) captchaUnlessBypassed(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch, banReason, headerReason, origin string) bool {
	if b.bypassesCaptcha(req, match) {
		return false
	}
	return b.handleCaptchaKindServeHTTP(rw, req, states, banReason, headerReason, origin)
}

// serveAppsecCaptchaGate serves this router's captcha gate for AppSec: a captcha verdict, or a captcha form POST AppSec let through.
// False means a widget asset, a cleared gate, or a bypassCaptcha rule, and the caller continues.
func (b *Bouncer) serveAppsecCaptchaGate(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch) bool {
	if b.bypassesCaptcha(req, match) {
		return false
	}
	return b.handleCaptchaKindServeHTTP(rw, req, states, configuration.ReasonAPPSEC, headerReasonAppsec, originAppsec)
}

// handleCaptchaKindServeHTTP writes a challenge, a solved-form redirect, or a downgrade ban.
// Parameters follow handleBanServeHTTP: banReason is the ban template reason on a downgrade, headerReason names the challenge page.
// When the captcha Redis cannot answer, the captcha owner's action decides: the challenge, a ban, or false.
// False means a widget asset, a cleared gate, that passthrough, or a step that observes, and the caller
// continues. A step that observes still asks whether the client solved the captcha, and does not validate a form.
func (b *Bouncer) handleCaptchaKindServeHTTP(rw http.ResponseWriter, req clientrequest.Request, states *legStates, banReason, headerReason, origin string) bool {
	if !b.captchaLeg.subscribed {
		b.log.Warn(msgCaptchaUnsubscribed, "leg", "captcha", "instanceName", b.captchaLeg.instanceName)
		return b.handleBanServeHTTP(rw, req, states, banReason, headerReasonCaptchaDowngrade, origin)
	}
	captchaClient := b.usableCaptcha()
	if captchaClient == nil {
		return b.handleBanServeHTTP(rw, req, states, banReason, headerReasonCaptchaDowngrade, origin)
	}

	// Same-origin widget assets must load while the visitor is still unsolved.
	if captchaClient.IsCustomResourceRequest(req.Request) {
		return false
	}

	// A solved client that posts the challenge marker is a second-tab submit, not origin traffic.
	gateCheck := captchaClient.Check(req)
	if gateCheck.Passed {
		if !states.observes() && captchaClient.HasChallengeMarker(req.Request) {
			captchaClient.WriteFormRedirect(rw, req, b.remediationCustomHeader, states.appendTo(headerValueCaptchaSolved))
			return true
		}
		return false
	}

	// The captcha Redis could not say whether this client solved it. A posted form still gets its answer from
	// the captcha: it is not origin traffic.
	switch gateCheck.OutageAction {
	case configuration.FailureActionPassthrough:
		if !captchaClient.HasChallengeMarker(req.Request) {
			return false
		}
	case configuration.FailureActionBan:
		outageReason := headerReasonCaptchaFailure
		if gateCheck.BackingOff {
			outageReason = headerReasonCaptchaBackoff
		}
		return b.handleBanServeHTTP(rw, req, states, banReason, outageReason, origin)
	}

	if states.observe(headerKindCaptcha, headerReason, origin) {
		return false
	}
	b.recordDropped(req, origin, "captcha")
	challengeValue := states.appendTo(formatRemediationHeader(headerKindCaptcha, headerReason, origin))
	captchaClient.ServeHTTP(rw, req, b.remediationCustomHeader, challengeValue, states.appendTo(headerValueCaptchaSolved))
	return true
}

// warnCaptchaSuperseded logs when a captcha rule lost to a ban from another leg. An observed ban wins over nothing.
func (b *Bouncer) warnCaptchaSuperseded(req clientrequest.Request, states *legStates, match httprule.ActionMatch) {
	if match.CaptchaName == "" || states.observes() {
		return
	}
	b.log.Warn("warnCaptchaSuperseded", "ip", req.IPAddrString(), "name", match.CaptchaName)
}

// remediateUnderActionRules writes kind and origin as the matched action rules allow.
// When kind is a ban and a captcha action rule also matched, it warns that the rule lost.
// When kind is a captcha and a bypassCaptcha rule matched, it writes nothing.
// False means that the step observes, or that a captcha kind did not write: a widget asset, a cleared gate,
// or a bypassCaptcha rule.
func (b *Bouncer) remediateUnderActionRules(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch, kind, origin string) bool {
	switch decisionscope.RemediationKind(kind) {
	case decisionscope.BannedValue:
		b.warnCaptchaSuperseded(req, states, match)
	case decisionscope.CaptchaValue:
		if b.bypassesCaptcha(req, match) {
			return false
		}
	}
	return b.handleRemediationServeHTTP(rw, req, states, kind, origin)
}

// banWarnCaptchaRule writes a ban. When a captcha action rule also matched, it warns that the rule lost.
// False means that the step observes, and the caller continues.
func (b *Bouncer) banWarnCaptchaRule(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch, reason, headerReason, origin string) bool {
	b.warnCaptchaSuperseded(req, states, match)
	return b.handleBanServeHTTP(rw, req, states, reason, headerReason, origin)
}
