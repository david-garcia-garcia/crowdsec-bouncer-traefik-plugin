package bouncer

import (
	"errors"
	"net/http"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
	configuration "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/failurecause"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// serveLAPI reports whether LAPI wrote the response.
// False means ServeHTTP continues with AppSec. A cleared captcha gate, a widget asset, and a captcha
// on a request a bypassCaptcha rule matched do not write.
func (b *Bouncer) serveLAPI(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch) bool {
	if match.SkipLapi || !b.lapiLeg.subscribed {
		states.set(&b.lapiLeg, legStateBypass)
		return false
	}
	lapiClient := b.loadedLAPI()
	if lapiClient == nil {
		states.setFailure(&b.lapiLeg, failurecause.NoConnection)
		return b.applyLapiFailureAction(rw, req, states, match, configuration.ReasonLAPI, headerReasonLAPIFailure, lapi.OriginPluginLapiFailure)
	}
	crowdsecMode := lapiClient.Mode()

	// Mapped scope headers for this request. Missing headers are omitted.
	scopes := decisionscope.RequestScopeValues(b.decisionScopeHeaders, req.Request)

	// live, stream, and alone consult the cache.
	if crowdsecMode == configuration.LiveMode || crowdsecMode == configuration.StreamMode || crowdsecMode == configuration.AloneMode {
		kind, origin, originID, lookupErr := lapiClient.LookupRemediation(req.IPAddrString(), req.IPAddr(), scopes)
		if lookupErr != nil {
			// Only the Redis engine fails a lookup. Any failure (down, timeout, auth, TLS) gets this router's
			// Redis failure action; passthrough skips the LAPI leg and does not fall through to LiveLookup.
			b.log.Error("serveLAPI:Get", "ip", req.IPAddrString(), "failureAction", b.lapiRedisFailureAction, "error", lookupErr)
			states.setFailure(&b.lapiLeg, failurecause.RedisFail)
			return b.applyFailureAction(rw, req, states, match, b.lapiRedisFailureAction, configuration.ReasonTECH, headerReasonCacheFail, lapi.OriginPluginTechCacheFail)
		}
		kind, origin = b.appliedLAPIRemediation(match, kind, origin, originID)
		switch {
		case decisionscope.IsActiveRemediation(kind):
			logger.Trace(b.log, "serveLAPI", appendScopesGroup([]any{"ip", req.IPAddrString(), "remediation", kind}, scopes)...)
			states.set(&b.lapiLeg, legStateBlocked)
			return b.remediateUnderActionRules(rw, req, states, match, kind, b.resolveDroppedOrigin(origin, originID))
		case kind == decisionscope.NoBannedValue:
			states.set(&b.lapiLeg, legStateOK)
			return false
		}
	}

	if crowdsecMode == configuration.StreamMode || crowdsecMode == configuration.AloneMode {
		if lapiClient.StreamHealthy() {
			// No decision affecting this IP.
			b.noteStreamMiss(states, lapiClient)
			return false
		}
		logger.Trace(b.log, "serveLAPI", "isCrowdsecStreamHealthy", false, "ip", req.IPAddrString())
		states.setFailure(&b.lapiLeg, failurecause.StreamUnhealthy)
		// Stream/alone never query LAPI per request. Miss is allow or failure action.
		return b.applyLapiFailureAction(rw, req, states, match, configuration.ReasonTECH, headerReasonStreamUnhealthy, lapi.OriginPluginTechStreamFail)
	}

	if crowdsecMode == configuration.LiveMode || crowdsecMode == configuration.NoneMode {
		kind, origin, lookupErr := lapiClient.LiveLookup(req.IPAddrString(), scopes, b.defaultDecisionSeconds)
		if lookupErr != nil {
			b.log.Debug("serveLAPI:LiveLookup", "error", lookupErr.Error())
			// A real decision outranks a failed or skipped query of the same lookup.
			if !decisionscope.IsActiveRemediation(kind) {
				return b.answerLiveLookupError(rw, req, states, match, lookupErr)
			}
		}
		kind, origin = b.appliedLAPIRemediation(match, kind, origin, 0)
		if kind == decisionscope.NoBannedValue {
			states.set(&b.lapiLeg, legStateOK)
			return false
		}
		logger.Trace(b.log, "serveLAPI:LiveLookup", appendScopesGroup([]any{"ip", req.IPAddrString(), "isBanned", kind}, scopes)...)
		states.set(&b.lapiLeg, legStateBlocked)
		return b.remediateUnderActionRules(rw, req, states, match, kind, origin)
	}
	return true
}

// noteStreamMiss notes the LAPI state of a stream or alone miss while the stream counts as healthy: ok once
// a stream load has finished, failure before that, when an empty store says nothing about the client.
func (b *Bouncer) noteStreamMiss(states *legStates, lapiClient *lapi.Client) {
	if states == nil {
		return
	}
	if !lapiClient.StreamLoaded() {
		states.setFailure(&b.lapiLeg, failurecause.StreamNotLoaded)
		return
	}
	states.set(&b.lapiLeg, legStateOK)
}

// answerLiveLookupError answers a live/none lookup that returned no active remediation and an error.
// A gate skip uses this router's LAPI backoff action; any other error is a failure and uses the failure
// action. False means the response was not written, and ServeHTTP continues with AppSec.
func (b *Bouncer) answerLiveLookupError(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch, lookupErr error) bool {
	if errors.Is(lookupErr, lapi.ErrGateSkip) {
		// The live gate is backing off: LAPI was not called and the failure action does not apply.
		states.set(&b.lapiLeg, legStateBackoff)
		return b.applyBackOffAction(rw, req, states, match, b.lapiBackOffAction, configuration.ReasonLAPI, headerReasonLAPIBackoff, lapi.OriginPluginLapiFailure)
	}
	states.setFailure(&b.lapiLeg, lapi.FailureCause(lookupErr))
	return b.applyLapiFailureAction(rw, req, states, match, configuration.ReasonLAPI, headerReasonLAPIFailure, lapi.OriginPluginLapiFailure)
}

// applyLapiFailureAction applies this router's LAPI failure action.
// Callers are a missing subscribed client, a live lookup error, and an unhealthy stream miss; each
// passes its own header reason (lapi-failure or stream-unhealthy). A live gate skip is not a
// failure: it uses applyBackOffAction. False means the response was not written, and ServeHTTP
// continues with AppSec.
func (b *Bouncer) applyLapiFailureAction(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch, banReason, headerReason, origin string) bool {
	return b.applyFailureAction(rw, req, states, match, b.lapiFailureAction, banReason, headerReason, origin)
}

// applyFailureAction applies passthrough, captcha, or ban (any other value) for a LAPI-leg failure:
// bouncerLapiFailureAction, or bouncerLapiRedisFailureAction for a failed Redis cache read.
func (b *Bouncer) applyFailureAction(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch, action, banReason, headerReason, origin string) bool {
	switch action {
	case configuration.FailureActionPassthrough:
		return false
	case configuration.FailureActionCaptcha:
		// A LAPI failure captcha downgrade keeps RemediationReason LAPI, stream-unhealthy included.
		return b.captchaUnlessBypassed(rw, req, states, match, configuration.ReasonLAPI, headerReason, origin)
	default:
		b.banWarnCaptchaRule(rw, req, states, match, banReason, headerReason, origin)
		return true
	}
}

// resolveDroppedOrigin returns origin when it is set.
// Otherwise it asks the published LAPI client for the name of originID.
func (b *Bouncer) resolveDroppedOrigin(origin string, originID uint16) string {
	if origin != "" {
		return origin
	}
	if originID == 0 {
		return ""
	}
	if client := b.loadedLAPI(); client != nil {
		return client.OriginName(originID)
	}
	return ""
}
