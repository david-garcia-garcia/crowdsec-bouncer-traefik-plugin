package bouncer

import (
	"html"
	"net/http"

	captcha "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/captcha"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
	configuration "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// handleRemediationServeHTTP writes captcha or ban for kind.
// True means the response was written. False means that the running step observes, or, for a captcha kind, a
// widget asset or a cleared gate.
//
// Captcha kind serves a challenge only when this router subscribed and the
// client is usable (every method, HEAD included). Unsubscribed captcha kind
// WARNs crowdsec bouncer captcha unsubscribed then handleBanServeHTTP.
func (b *Bouncer) handleRemediationServeHTTP(rw http.ResponseWriter, req clientrequest.Request, states *legStates, remediation, origin string) bool {
	kind := decisionscope.RemediationKind(remediation)
	logger.Trace(b.log, "handleRemediationServeHTTP", "ip", req.IPAddrString(), "remediation", kind)
	if kind == decisionscope.CaptchaValue {
		return b.handleCaptchaKindServeHTTP(rw, req, states, configuration.ReasonLAPI, headerReasonFromOrigin(origin), origin)
	}
	return b.handleBanServeHTTP(rw, req, states, configuration.ReasonLAPI, headerReasonFromOrigin(origin), origin)
}

// handleBanServeHTTP writes the operator ban template for this client with bouncerRemediationStatusCode.
// False means that the running step observes, and the caller continues.
func (b *Bouncer) handleBanServeHTTP(rw http.ResponseWriter, req clientrequest.Request, states *legStates, reason, headerReason, origin string) bool {
	return b.handleBanStatusServeHTTP(rw, req, states, reason, headerReason, origin, b.remediationStatusCode)
}

// handleBanStatusServeHTTP writes the operator ban template for this client with statusCode, or 499 when the client left.
// False means that the running step observes: the verdict is kept for the header and nothing is written.
func (b *Bouncer) handleBanStatusServeHTTP(rw http.ResponseWriter, req clientrequest.Request, states *legStates, reason, headerReason, origin string, statusCode int) bool {
	if states.observe(headerKindBan, headerReason, origin) {
		return false
	}
	b.recordDropped(req, origin, "ban")

	b.setRemediationHeader(rw, states, headerKindBan, headerReason, origin)
	if answerPageClientGone(rw, req) {
		return true
	}
	rw.Header().Set("Content-Type", b.banTemplateContentType)
	rw.Header().Set("Cache-Control", "no-cache, no-store")
	rw.WriteHeader(statusCode)
	if b.banTemplate == nil || req.Method == http.MethodHead || !statusAllowsBody(statusCode) {
		return true
	}
	templateData := map[string]string{
		"RemediationReason": reason,
		"ClientIP":          req.IPAddrString(),
		"Domain":            html.EscapeString(captcha.RequestDomain(req)),
	}

	if b.traceCustomHeader != "" {
		templateData["TraceID"] = b.traceID(req)
	}

	err := b.banTemplate.Execute(rw, templateData)
	if err != nil && !pageWriteClientGone(rw, req, err) {
		b.log.Warn("handleBanServeHTTP could not write template to ResponseWriter", "error", err)
	}
	return true
}

// writeNoStoreError writes a plain-text error the plugin answers itself (not a ban, not a captcha),
// with Cache-Control no-cache, no-store so a cache in front of Traefik does not store it.
func writeNoStoreError(rw http.ResponseWriter, text string, statusCode int) {
	rw.Header().Set("Cache-Control", "no-cache, no-store")
	http.Error(rw, text, statusCode)
}

// statusAllowsBody reports whether net/http lets a response with statusCode carry a body.
func statusAllowsBody(statusCode int) bool {
	return statusCode != http.StatusNoContent && statusCode != http.StatusNotModified
}

// recordDropped counts a remediating response on the connection usage-metrics window, both the request and the byte series.
func (b *Bouncer) recordDropped(req clientrequest.Request, origin, remediation string) {
	if client := b.loadedLAPI(); client != nil {
		client.IncDropped(origin, req.IPType(), remediation)
		client.IncDroppedBytes(origin, req.IPType(), req.EstimatedSize())
	}
}
