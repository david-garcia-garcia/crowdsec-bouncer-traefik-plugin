package bouncer

import (
	"errors"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/wafhop"
)

// Answers shared by the WAF legs (AppSec, ModSec) when the client body could not be buffered.
// None is a WAF verdict nor a WAF failure, so none bans nor uses the leg's fallback.

// WARN lines for a body without Content-Length that did not arrive within the leg's read timeout.
// Each is debounced on its own text, so each leg logs at most once per window.
const (
	msgAppsecBodyReadTimeout = "AppSec request body not received within appsecBodyReadTimeout; request blocked. Exclude streaming routes with a bouncerActionRules bypassAppsec (or bypass) rule"
	msgModsecBodyReadTimeout = "ModSec request body not received within modsecBodyReadTimeout; request blocked. Exclude streaming routes with a bouncerActionRules bypassModsec (or bypass) rule"
)

// bodyReadTimeoutWarnWindow is the debounce window of the body read deadline WARN.
const bodyReadTimeoutWarnWindow = 5 * time.Second

// Status and text Traefik's own proxy answers when the inbound request context is canceled.
const (
	statusClientClosedRequest = 499
	textClientClosedRequest   = "Client Closed Request"
)

// handleClientDisconnectedServeHTTP answers 499, as Traefik usually does without this middleware. A client that
// only closed its sending side still reads it, and with no status net/http would send an empty 200.
// It does not ban and does not call next. The caller returns so ServeHTTP stops.
func (b *Bouncer) handleClientDisconnectedServeHTTP(rw http.ResponseWriter, req clientrequest.Request, states *legStates, leg string) {
	logger.Trace(b.log, "client disconnected before the leg answered", "ip", req.IPAddrString(), "leg", leg)
	b.setRemediationHeader(rw, states, headerKindError, headerReasonClientDisconnected, "")
	writeNoStoreError(rw, textClientClosedRequest, statusClientClosedRequest)
}

// answerPageClientGone answers 499 instead of a ban or AppSec page when the client left before the page was
// written, and reports whether it did. The caller sets the remediation header first, so the verdict stays in
// the access log: only the delivery failed.
func answerPageClientGone(rw http.ResponseWriter, req clientrequest.Request) bool {
	if req.Context().Err() == nil {
		return false
	}
	writeNoStoreError(rw, textClientClosedRequest, statusClientClosedRequest)
	return true
}

// pageWriteClientGone reports whether writing a page failed because the client left, and then records 499.
// The status line is already sent, so this WriteHeader never reaches the client: Traefik's access log keeps
// the last status it was given. A write deadline (entry point writeTimeout) also cancels the request context
// on HTTP/1.1 and is not the client leaving, so it returns false.
func pageWriteClientGone(rw http.ResponseWriter, req clientrequest.Request, err error) bool {
	if req.Context().Err() == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		return false
	}
	rw.WriteHeader(statusClientClosedRequest)
	return true
}

// handleServerReadTimeoutServeHTTP answers a client body the entry point readTimeout cut.
// On HTTP/1.1 net/http also cancels the request context and the status is 499, as Traefik usually answers
// without this middleware. On HTTP/2 it is 400: Traefik's own 502 or 504 there would blame a backend nobody called.
// Not a ban: no ban template, no dropped metrics, no origin, no leg fallback.
func (b *Bouncer) handleServerReadTimeoutServeHTTP(rw http.ResponseWriter, req clientrequest.Request, states *legStates, leg string) {
	logger.Trace(b.log, "entry point readTimeout cut the request body", "ip", req.IPAddrString(), "leg", leg)
	b.setRemediationHeader(rw, states, headerKindError, headerReasonServerReadTimeout, "")
	if req.Context().Err() != nil {
		writeNoStoreError(rw, textClientClosedRequest, statusClientClosedRequest)
		return
	}
	writeNoStoreError(rw, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
}

// handleClientBodyReadServeHTTP answers 400 when the client body could not be read whole and the
// client is still connected, for a reason other than the server read timeout.
// Not a ban: no ban template, no dropped metrics, no origin, no leg fallback.
func (b *Bouncer) handleClientBodyReadServeHTTP(rw http.ResponseWriter, req clientrequest.Request, states *legStates, leg string, err error) {
	b.log.Debug("client body read failed while buffering the request body", "ip", req.IPAddrString(), "leg", leg, "error", err)
	b.setRemediationHeader(rw, states, headerKindError, headerReasonClientBodyRead, "")
	writeNoStoreError(rw, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
}

// handleBodyReadTimeoutServeHTTP answers 400 when a body without Content-Length did not arrive within
// the leg's read timeout, whatever the leg's failure action says: no ban template, no dropped metrics,
// no leg fallback, and next is not called. warning is that leg's debounced WARN; it names the request
// by path only, so a query string never reaches the log.
func (b *Bouncer) handleBodyReadTimeoutServeHTTP(rw http.ResponseWriter, req clientrequest.Request, states *legStates, leg, warning string, timeout time.Duration) {
	logger.Debounced(b.log, slog.LevelWarn, bodyReadTimeoutWarnWindow, warning,
		"ip", req.IPAddrString(), "leg", leg, "method", req.Method, "host", req.Host, "path", req.URL.Path, "timeout", timeout.String())
	b.setRemediationHeader(rw, states, headerKindError, headerReasonBodyReadTimeout, "")
	writeNoStoreError(rw, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
}

// enableFullDuplexForUnreadClientBody switches the response to full duplex when the request body still
// ends in the unread client body (AppSec truncated it at its limit and no later leg read the rest), so
// next streams every client byte even when origin answers while it still reads. Without it, the HTTP/1
// server discards up to 256 KiB of the unread body once the response starts. A body the legs buffered
// whole leaves the response as it is. When the writer cannot switch, next still runs as before.
func (b *Bouncer) enableFullDuplexForUnreadClientBody(rw http.ResponseWriter, req clientrequest.Request) {
	if !wafhop.ReplayHasUnreadClientBody(req.Request) {
		return
	}
	if err := http.NewResponseController(rw).EnableFullDuplex(); err != nil {
		b.log.Debug("ServeHTTP:enableFullDuplex", "ip", req.IPAddrString(), "error", err)
	}
}
