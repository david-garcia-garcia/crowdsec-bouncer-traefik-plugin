# Requirement
IssueKey: 2026-12-25-response-write-deadline

## Problem
The plugin writes its own responses without a time limit. Traefik sets none by default. A client that stops reading or disappears keeps the request, its goroutine and the page in memory: about 16 minutes on Linux defaults for a client that disappears, and with no limit for one that keeps acknowledging a closed window.

## Current (code)
- Relayed AppSec page: `rw.Write` with no deadline — `pkg/bouncer/bouncer_serve_appsec_verdict.go` `handleAppsecResponseServeHTTP`
- Ban page: template written straight to the client — `pkg/bouncer/bouncer_serve_remediation.go` `handleBanStatusServeHTTP`
- Plain-text errors — `pkg/bouncer/bouncer_serve_remediation.go` `writeNoStoreError`; `pkg/bouncer/bouncer.go` `ServeHTTP` (502)
- Captcha page and redirects — `pkg/captcha/captcha.go` `ServeHTTP`, `WriteSolvedRedirect`
- ModSecurity block — `pkg/modsecurity/inspect.go` `WriteBlock`, called from `pkg/bouncer/bouncer_serve_modsec.go`
- Existing duration settings: a Go duration string, more than 0, no disabled value — `pkg/configuration/configuration.go` `timeoutFields`, `positiveDuration`
- A read-side precedent that uses `http.ResponseController` — `pkg/wafhop/body.go` `cutBodyRead`

## Desired
1. Every response the plugin writes itself is bounded by a write deadline the plugin owns, through one shared helper.
2. A stalled or vanished client releases the request when it expires; the final flush is inside the deadline.
3. A request passed to next is never bounded by it, and a kept-alive connection stays usable afterwards.
4. Public setting `bouncerResponseWriteTimeout`, default 30s, following the existing duration settings.
5. A shorter Traefik limit is not lengthened where avoidable; what remains is documented.
6. `Content-Length` stays on the responses that have it.
7. An expired deadline is a debounced WARN; a client that closed the connection is DEBUG.
8. Docs recommend Traefik `writeTimeout` and a concurrency limit, and say the deadline does not bound bursts.

## Affected
- `pkg/bouncer`, `pkg/configuration`, the error log of the three response writers, configuration and failure-mode docs.

## Out of scope
- How AppSec and ModSecurity responses are read, capped, or relayed (`pkg/appsec/query.go`, `modsecurity.WriteBlock`): a parallel change owns that.
- Responses of the application behind the plugin.

## Unknowns
- How the plugin's deadline and Traefik's entrypoint and router `writeTimeout` combine.
- Whether an HTTP/1.1 write deadline works from a plugin before Traefik v3.7.17.
- Whether an HTTP/2 stream deadline releases a request when the TCP connection itself is blocked.

## Tensions
- none
