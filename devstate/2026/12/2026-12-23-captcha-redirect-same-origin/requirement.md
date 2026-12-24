# Requirement
IssueKey: 2026-12-23-captcha-redirect-same-origin

## Problem
The two captcha redirects copy the request URL into `Location`. A request target that starts with `//` becomes a redirect to another host. Upstream maxlerebourg/crowdsec-bouncer-traefik-plugin#452 (open) fixes the same defect there.

## Current (code)
- Solved captcha: `302` to `req.URL.String()` — `pkg/captcha/captcha.go` `ServeHTTP`
- Leftover challenge form with a valid gate cookie: `302` to `r.URL.String()` — `pkg/captcha/captcha.go` `WriteSolvedRedirect`
- Caller of `WriteSolvedRedirect` — `pkg/bouncer/bouncer_serve_captcha.go` `handleCaptchaKindServeHTTP`
- The path and query without scheme or host already exist as `OriginFormURI()` — `pkg/clientrequest/request.go`
- The defect is recorded — `knowledge/debt/2026-11-14-captcha-redirect-same-origin-path.md`

## Desired
1. Both redirects send the visitor to the path and query of the request on the same origin, never to another host.
2. An ordinary path and its query stay as they are.
3. Tests cover both redirects with `//evil.example/`, an absolute-form target, and an ordinary path with a query.

## Affected
- `pkg/captcha`, `pkg/bouncer` (call site), the captcha routing and widget specs and their usage docs.

## Out of scope
- The other parts of upstream #452: form reader limits, multipart, the token in the query.

## Unknowns
- Whether Traefik lets a `//` path reach a middleware.

## Tensions
- `core_plugin_middleware_captcha-routing` says "302 Found to the same request URL"; for a `//` path the same URL is another host.
