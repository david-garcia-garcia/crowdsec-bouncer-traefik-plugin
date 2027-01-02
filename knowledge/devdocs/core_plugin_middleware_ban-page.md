# Ban page

## Language

**Ban page**:
The operator remediation HTTP response `handleBanStatusServeHTTP` writes: a status (`remediationStatusCode` through `handleBanServeHTTP`; the AppSec `http_status` from 200 to 599 for an AppSec ban; `rateLimitStatusCode` for a rate-limit `ratelimit` answer), `Content-Type` from the ban template, optional template body. Not AppSec envelope relay and not captcha `ServeHTTP`.
_Avoid_: AppSec `user_body_content`, captcha challenge HTML

## Overview

Ban kind (and captcha fallbacks that ban) share one writer. Pass `headerReason` at each call site. Set response headers before `WriteHeader`. HEAD, a nil template, and a 204 or 304 status skip the body and still carry those headers.

## How to use

- Set `Cache-Control: no-cache, no-store` next to `Content-Type` and before `WriteHeader`.
- HEAD and nil-template bans inherit that Set the same way `Content-Type` already does.
- Do not add extra directives (`private`, `max-age`, `must-revalidate`, `Pragma`).
- Ban paths call `handleBanServeHTTP` (status `remediationStatusCode`). The AppSec ban calls `handleBanStatusServeHTTP` with `appsecBanStatusCode`, which relays the AppSec `http_status` when it is from 200 to 599 (CrowdSec always sends one: 403 by default, 429 for `RateLimit()`, or the `SetReturnCode()` / `user_blocked_http_code` value) and falls back to `remediationStatusCode` otherwise. Do not swap the 403 for `remediationStatusCode`: the bouncer cannot tell the default from `SetReturnCode(403)`.
- The rate-limit `ratelimit` answer (`answerRateLimit`, also for a `captcha` bucket answered as `ratelimit`) is the other direct caller: `handleBanStatusServeHTTP` with `rateLimitStatusCode` (default 429, independent of `remediationStatusCode`), after `Retry-After` is set on `rw` (`core_plugin_ratelimit.md`). The rate-limit failure action `ban` goes through `handleBanServeHTTP`.
- Do not set `Retry-After` in `handleBanStatusServeHTTP`, and do not carry a decision end to it: a decision's time left is not a retry time (spec `core_plugin_middleware_bouncer`, "Bans carry no Retry-After", a design decision already evaluated). The only `Retry-After` on a ban page is the one `answerRateLimit` sets before calling it.
- A client that left does not get the page: `answerPageClientGone` answers 499 before the status line, after `recordDropped` and the remediation header, so the verdict stays countable. When the page write fails, `pageWriteClientGone` calls `WriteHeader(499)` again (only the access log sees it; Traefik's `compress` listed before the bouncer swallows it) and nothing is logged. A write deadline (`os.ErrDeadlineExceeded`) or a request context still alive keeps the WARN. The AppSec relay uses the same two functions (`pkg/bouncer/bouncer_serve_waf.go`).
- The AppSec envelope relay does not go through this writer: it sets its own `Cache-Control: no-cache, no-store` default before copying `user_headers`, so a CrowdSec `Cache-Control` replaces it (`core_plugin_appsec`).
- Pass an explicit `headerReason` into `handleBanServeHTTP` next to template `reason` and metrics `origin`. Ask `states.observe` first, and return false when it is true (`core_plugin_middleware_observe-only.md`). Write the header with `setRemediationHeader(rw, states, headerKindBan, headerReason, origin)`: it does nothing without a header name, and it adds the leg states. Do not set `formatRemediationHeader` output on `rw` directly. Only `lapi` (with a non-empty origin, `o=<origin>`) and `ratelimit` (with a bucket, `a=ban,r=ratelimit,b=<bucket>`) add a member to `a=ban,r=<reason>`. Do not infer captcha-downgrade / `appsec` / `appsec-challenge-empty` / `appsec-action-empty` from origin alone.
- `{{ .TraceID }}` is set only when `bouncerTraceHeadersCustomName` is non-empty, from `b.traceID(req)` (`pkg/bouncer/trustedtraceid.go`): the first value of that header when it passes `trustedTraceID` (`^[A-Za-z0-9_.:-]{1,200}$`), else empty. `applyAppsecServeHTTP` passes the same `b.traceID(req)` as `appsec.Policy.TransactionID`, so the ban page and the AppSec `request_uuid` always match. Do not read the header or call `trustedTraceID` anywhere else.
- Do not share a helper package with captcha `ServeHTTP`. Captcha does not import the closed table; the bouncer formats the challenge-page value.

## Pattern snippet

```go
if states.observe(headerKindBan, headerReason, origin) {
	return false
}
b.recordDropped(req, origin, "ban")
b.setRemediationHeader(rw, states, headerKindBan, headerReason, origin)
rw.Header().Set("Content-Type", b.banTemplateContentType)
rw.Header().Set("Cache-Control", "no-cache, no-store")
rw.WriteHeader(statusCode)
```

## Key files

- `pkg/bouncer/bouncer_serve_remediation.go` (`handleBanServeHTTP`, `handleBanStatusServeHTTP`)
- `pkg/bouncer/bouncer_serve_appsec_verdict.go` (`appsecBanStatusCode`)
- `pkg/bouncer/remediation_header.go`
- `pkg/bouncer/trustedtraceid.go` (`traceID`, `trustedTraceID`)

## Gotchas

- All ban call sites inherit the one Set on `handleBanStatusServeHTTP` (`handleBanServeHTTP` forwards `remediationStatusCode` to it). Each site passes its own `headerReason`.
- Challenge HTML Cache-Control lives on `core_plugin_middleware_captcha-widget`, not here.
