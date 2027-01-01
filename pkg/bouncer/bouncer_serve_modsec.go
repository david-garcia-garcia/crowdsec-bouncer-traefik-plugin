package bouncer

import (
	"errors"
	"net/http"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
	configuration "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/failurecause"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/modsecurity"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/wafhop"
)

// legModsec names the ModSec leg in client-body logs.
const legModsec = "modsec"

// originModsec is the usage-metrics origin of a block the CRS sidecar decided.
const originModsec = "modsec"

// serveModSec runs the CRS sidecar inspect after LAPI and AppSec. True means the response was written.
// False means allow, a failure or backoff action that lets the request through, or a leg that observes:
// ServeHTTP calls next.
func (b *Bouncer) serveModSec(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch) bool {
	if b.modsecLeg.skips(states, match.SkipModsec) {
		return false
	}
	client := b.loadedModSec()
	if client == nil {
		states.setFailure(&b.modsecLeg, failurecause.NoInstance)
		return b.applyModsecFailureAction(rw, req, states, match)
	}
	blocked, err := client.Inspect(req, http.NewResponseController(rw))
	switch {
	case err == nil && blocked == nil:
		states.set(&b.modsecLeg, legStateOK)
		return false
	case err == nil:
		states.set(&b.modsecLeg, legStateBlock)
		if states.observe(headerKindBan, headerReasonModsec, "") {
			client.DiscardBlock(blocked)
			return false
		}
		b.recordDropped(req, originModsec, "ban")
		b.setRemediationHeader(rw, states, headerKindBan, headerReasonModsec, "")
		modsecurity.WriteBlock(rw, blocked)
		return true
	case errors.Is(err, modsecurity.ErrGateSkip):
		// The admission gate is backing off: the sidecar was not called and the failure action does not apply.
		states.set(&b.modsecLeg, legStateBackoff)
		return b.applyBackOffAction(rw, req, states, match, b.modsecBackOffAction, configuration.ReasonMODSEC, headerReasonModsecBackoff, lapi.OriginPluginModsecFailure)
	case errors.Is(err, wafhop.ErrBodyReadTimeout):
		b.handleBodyReadTimeoutServeHTTP(rw, req, states, legModsec, msgModsecBodyReadTimeout, client.BodyReadTimeout())
		return true
	case errors.Is(err, modsecurity.ErrBodyTooLarge):
		b.log.Debug("serveModSec: request body over modsecBodyLimit", "ip", req.IPAddrString())
		// Inspect left the whole body on the request, so an observed one goes on uninspected.
		if states.observe(headerKindError, headerReasonBodyTooLarge, "") {
			return false
		}
		b.setRemediationHeader(rw, states, headerKindError, headerReasonBodyTooLarge, "")
		writeNoStoreError(rw, "Request body too large", http.StatusRequestEntityTooLarge)
		return true
	case errors.Is(err, wafhop.ErrServerReadTimeout):
		b.handleServerReadTimeoutServeHTTP(rw, req, states, legModsec)
		return true
	case errors.Is(err, wafhop.ErrClientDisconnected):
		b.handleClientDisconnectedServeHTTP(rw, req, states, legModsec)
		return true
	case errors.Is(err, wafhop.ErrClientBodyRead):
		b.handleClientBodyReadServeHTTP(rw, req, states, legModsec, err)
		return true
	default:
		b.log.Debug("serveModSec: no sidecar verdict", "ip", req.IPAddrString(), "error", err)
		states.setFailure(&b.modsecLeg, modsecurity.FailureCause(err))
		return b.applyModsecFailureAction(rw, req, states, match)
	}
}

// applyModsecFailureAction applies bouncerModsecFailureAction when the sidecar gave no verdict
// or no ModSec client is published. False means passthrough, a captcha gate the client cleared,
// a bypassCaptcha rule, or a leg that observes.
func (b *Bouncer) applyModsecFailureAction(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch) bool {
	switch b.modsecFailureAction {
	case configuration.FailureActionPassthrough:
		return false
	case configuration.FailureActionCaptcha:
		return b.captchaModsecFailure(rw, req, states, match)
	default:
		return b.banWarnCaptchaRule(rw, req, states, match, configuration.ReasonMODSEC, headerReasonModsecFailure, lapi.OriginPluginModsecFailure)
	}
}

// captchaModsecFailure serves the captcha gate for the ModSec failure action.
// False means a widget asset, a cleared gate, or a bypassCaptcha rule, and the caller continues.
func (b *Bouncer) captchaModsecFailure(rw http.ResponseWriter, req clientrequest.Request, states *legStates, match httprule.ActionMatch) bool {
	if b.bypassesCaptcha(req, match) {
		return false
	}
	return b.handleCaptchaKindServeHTTP(rw, req, states, configuration.ReasonMODSEC, headerReasonModsecFailure, lapi.OriginPluginModsecFailure)
}
