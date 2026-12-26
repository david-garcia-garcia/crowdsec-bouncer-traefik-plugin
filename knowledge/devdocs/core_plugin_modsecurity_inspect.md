# ModSecurity inspect

## Language

**Inspect copy**:
The sidecar HTTP request this plugin builds from the inbound request: same method and `RequestURI`, `Host` set to inbound `req.Host`, headers as Traefik left them minus the shared hop-by-hop list and `Content-Length` (`wafhop.CopyEndToEndHeaders`), and the buffered body (with or without a client `Content-Length`) with a `Content-Length` rebuilt from the forwarded bytes. Not an AppSec JSON forward.
_Avoid_: `X-Crowdsec-Appsec-*`, setting `X-Real-IP`, appending `RemoteAddr` to `X-Forwarded-For`

**Copied block**:
Sidecar HTTP 3xx or 4xx, read whole into a `modsecurity.Block` and then sent to the client by `modsecurity.WriteBlock` (end-to-end headers except `Server`, `Content-Length` of the page, status, page). `Cache-Control` defaults to `no-cache, no-store`; a sidecar `Cache-Control` replaces it. `next` is not called. Not a WAF failure.
_Avoid_: following a sidecar 3xx, treating 5xx as a block page, writing the block inside `Inspect`, streaming the page from the sidecar connection

**Unusable block page**:
A sidecar 3xx or 4xx whose page is over `wafhop.ResponseBodyLimit` (1 MiB) or does not arrive whole (`modsecurity.ErrBlockPageUnusable`). Still a block: the bouncer answers its own ban page. Not a WAF failure.
_Avoid_: applying `bouncerModsecFailureAction`, relaying part of a page

**WAF failure**:
The sidecar gave no verdict (`modsecurity.ErrUnavailable`): transport error or timeout, sidecar HTTP 5xx, a request that could not be built, or an admission error. Never a client body. The sidecar 5xx body is not forwarded. The request follows the failure action. Not a copied block.
_Avoid_: copying the 5xx body, treating 5xx as CRS ban

**Failure action**:
The per-router `bouncerModsecFailureAction` (`passthrough` | `ban` | `captcha`) applied on a WAF failure or a missing subscribed Client. Same values and validation as `bouncerLapiFailureAction` and `bouncerAppsecFailureAction`, but the default is `passthrough` (`configuration.EffectiveModsecFailureAction("")`).
_Avoid_: `bouncerModsecFailMode`, `open`/`close`, an empty 502

## Overview

`modsecurity.Client.Inspect` copies the inbound request to `modsecUrl` and classifies the sidecar status. It never writes the client response: `serveModSec` does. Client reclaim lives on `core_plugin_modsecurity_client.md`. Serve order: `core_plugin_middleware.md`. Spec: `core_plugin_modsecurity_inspect`.

## How to use

- Call `serveModSec` after AppSec. True means the response was written. False means ServeHTTP calls `next`.
- Skip inspect when `ActionMatch.SkipModsec` or the route did not subscribe. Do not buffer the body, do not consult the Gate, and do not call the sidecar.
- A missing subscribed Client applies that router's failure action (`applyModsecFailureAction`).
- `Inspect(req, ctrl)` returns `(*modsecurity.Block, error)`. `ctrl` is `http.NewResponseController(rw)` (`nil` in unit tests); the failure action is not an input. `nil, nil` is allow. A non-nil block holds the status, the headers and the whole page, and the sidecar connection is already released: set `a=ban,r=modsec` (when `bouncerRemediationHeadersCustomName` is set), `recordDropped` with origin `modsec` and remediation `ban`, then `modsecurity.WriteBlock(rw, block)`, and log its error (WARN `serveModSec could not write modsec block`).
- Errors: `modsecurity.ErrUnavailable` → failure action. `modsecurity.ErrBlockPageUnusable` → `handleBanServeHTTP` with reason `MODSEC`, header `a=ban,r=modsec`, origin `modsec`; `Inspect` has logged one debounced WARN (`modsecurity.MsgBlockPageUnusable`) and recorded success on the Gate. `modsecurity.ErrGateSkip` → the router's backoff action `bouncerModsecBackOffAction` through `applyBackOffAction` (default `passthrough` → `next`; `ban` → `a=ban,r=modsec-backoff`, RemediationReason `MODSEC`, origin `plugin:modsec_failure`; `captcha` → `a=captcha,r=modsec-backoff`), never the failure action. `modsecurity.ErrBodyTooLarge` (= `wafhop.ErrBodyTooLarge`) → HTTP 413 with `Cache-Control: no-cache, no-store` (`writeNoStoreError`), sidecar not called. `wafhop.ErrBodyReadTimeout` → 400 `a=error,r=body-read-timeout` with the ModSec WARN (`handleBodyReadTimeoutServeHTTP`, timeout from `client.BodyReadTimeout()`), sidecar not called. `wafhop.ErrClientDisconnected` and `wafhop.ErrClientBodyRead` → the shared bouncer handlers. None of the three bans or applies the failure action or the backoff action.
- Order inside Inspect: body (shared rules, `core_plugin_wafhop_shared-request.md`) → Gate `Admit` → sidecar hop. AppSec `Query` uses the same order.
- Body: there is no method list and no length or HTTP-version check. Any body up to `modsecBodyLimit` goes to the sidecar, GET and OPTIONS included; CRS decides (920170/920171 block a body on GET/HEAD). Every body goes through `wafhop.ReadBody(req, c.bodyLimit, wafhop.RejectOverLimit, ctrl, c.bodyReadTimeout)`; a body without `Content-Length` is read under `modsecBodyReadTimeout`, so leaving the header out does not skip CRS. A whole body AppSec already buffered is reused with no timer.
- Sidecar HTTP 2xx allows (do not copy the sidecar body). Sidecar 3xx/4xx is a block. Sidecar 5xx is a WAF failure: Record failure, return `ErrUnavailable`. `Inspect` defers `wafhop.ReleaseResponse` for every status (`core_plugin_wafhop_shared-request.md`).
- Failure action: `passthrough` returns false. `ban` writes the ban template with `bouncerRemediationStatusCode`, RemediationReason `MODSEC` (`configuration.ReasonMODSEC`), header `a=ban,r=modsec-failure`, origin `plugin:modsec_failure` (`lapi.OriginPluginModsecFailure`). `captcha` serves the router captcha with `a=captcha,r=modsec-failure`; a client that already cleared the gate continues.
- Unreachable sidecar and sidecar 5xx log ERROR `crowdsec modsec sidecar unavailable` (`modsecurity.MsgUnavailable`) through `logger.Debounced` for 5 seconds, with `host` and `reason` (`unreachable` plus the transport error in `error`, or `status` plus `statusCode`). Keep that debounce: with `modsecUnhealthyBackOffPeriodSecs` `0` there is no gate, and nothing else bounds the line. The logged `error` is `transportCause(err)`, the `*url.Error` cause without the URL, because the sidecar URL carries the visitor's path and query. A Gate `Admit` error logs ERROR `fail to admit ModSec request` with `error`, like AppSec.
- When the Client holds a Gate, `Admit` after the body is read and before the sidecar hop. A denied admission returns `ErrGateSkip`: no Record, no sidecar call, no failure action. A usable inspect (2xx or copied 3xx/4xx) Records success. Transport error or sidecar 5xx Records failure.
- Inbound cancel (`wafhop.IsInboundCanceled`) before or during the sidecar hop returns `wafhop.ErrClientDisconnected`: nothing written, no Record, no failure action, no `next`.
- Set sidecar request `Host` to inbound `req.Host`. Copy Traefik headers with `wafhop.CopyEndToEndHeaders` (names the client lists in `Connection` are still copied). Do not set `X-Real-IP`. Do not append `RemoteAddr` to `X-Forwarded-For`. Plugin remediations and logs keep using `pkg/ip.GetRemoteIP` then `clientrequest.New`. Sidecar `REMOTE_ADDR` stays the Traefik-to-sidecar hop unless the CRS image sets `REMOTEIP_*` / `REAL_IP_*`.

## Pattern snippet

```go
blocked, err := client.Inspect(req.Request, http.NewResponseController(rw))
switch {
case err == nil && blocked == nil:
	return false
case err == nil:
	b.recordDropped(req, originModsec, "ban")
	b.setRemediationHeader(rw, headerKindBan, headerReasonModsec, "")
	if writeErr := modsecurity.WriteBlock(rw, blocked); writeErr != nil {
		b.log.Warn("serveModSec could not write modsec block", "ip", req.IPAddrString(), "error", writeErr)
	}
	return true
case errors.Is(err, modsecurity.ErrBlockPageUnusable):
	b.handleBanServeHTTP(rw, req, configuration.ReasonMODSEC, headerReasonModsec, originModsec)
	return true
case errors.Is(err, modsecurity.ErrGateSkip):
	return false
case errors.Is(err, wafhop.ErrBodyReadTimeout):
	b.handleBodyReadTimeoutServeHTTP(rw, req, legModsec, msgModsecBodyReadTimeout, client.BodyReadTimeout())
	return true
case errors.Is(err, modsecurity.ErrBodyTooLarge):
	http.Error(rw, "Request body too large", http.StatusRequestEntityTooLarge)
	return true
// wafhop.ErrClientDisconnected, wafhop.ErrClientBodyRead: shared handlers
default:
	return b.applyModsecFailureAction(rw, req, match)
}
```

## Key files

- `pkg/modsecurity/inspect.go` (`Inspect`, `Block`, `WriteBlock`)
- `pkg/modsecurity/client_http.go` (`CheckRedirect`)
- `pkg/bouncer/bouncer_leg_modsec.go` (bind)
- `pkg/bouncer/bouncer_serve_modsec.go` (`serveModSec`, `applyModsecFailureAction`)
- `pkg/bouncer/bouncer_serve_waf.go` (shared client-body answers)
- `pkg/bouncer/bouncer.go` (`ServeHTTP` after AppSec)
- `pkg/httprule/action.go` (`SkipModsec`)

## Gotchas

- The failure action applies to `ErrUnavailable` and a missing subscribed Client only. It does not apply to a copied 3xx/4xx, HTTP 413, a gate skip, a body read timeout, or a client-body error.
- A gate skip on either leg continues without that leg and without its failure action. An AppSec skip still runs ModSec, and a ModSec skip still lets AppSec have run first. Failures before the trip still apply the failure action.
- The default is `passthrough`, as for AppSec and unlike LAPI (`ban`). A sidecar outage lets traffic through unless the operator asks otherwise.
- `CheckRedirect` must return `http.ErrUseLastResponse` so a sidecar 302 is a copied block, not a followed hop.
- Do not hand the sidecar's `resp.Body` to the bouncer: a visitor who stops reading would hold one of the `modsecMaxConnections` until `modsecHttpTimeout`, and a slow one would get a cut page. `TestServeHTTP_stalledVisitorsDoNotHoldSidecarConnections` guards it. Do not forward the 5xx body.
- A broken block page is not `ErrUnavailable`, although AppSec treats a broken response body as a failure: ModSec's verdict is the status, AppSec's is in the body. With the default `passthrough`, `ErrUnavailable` would let through a request CRS blocked.
- `Content-Length` on the client response is the page's length, also when the sidecar sent it chunked. On HEAD and 304 the sidecar's own value stays.
- `WriteBlock` deletes on `rw` only the names the sidecar sends, so `a=ban,r=modsec` set before it survives unless the sidecar sends that same header.
- `WriteBlock` sets `Cache-Control: no-cache, no-store` before that delete-then-copy, so the sidecar's own `Cache-Control` wins and a block without one (a heuristically cacheable 301/404/405, RFC 9111) is not stored by a cache in front of Traefik. No other cache directive is added.
