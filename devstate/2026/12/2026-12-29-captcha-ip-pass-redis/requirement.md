# Requirement
IssueKey: 2026-12-29-captcha-ip-pass-redis

## Problem
A solved captcha is remembered only in a signed cookie, on the host where it was solved. A client that does not keep that cookie (another browser or app on the same address, another host name, a client without a cookie jar) is challenged again, although its address already solved one. The plugin used to remember the solve by IP in the LAPI cache; `2026-09-17-captcha-stateless-gate` replaced that with the cookie.

## Current (code)
- `pkg/captcha/captcha.go` `Client.ServeHTTP`: on a provider pass, mints the gate cookie and answers 302. Nothing is stored on the server.
- `pkg/captcha/captcha.go` `Client.Check`: true only for a valid `crowdsec_captcha_gate` cookie (`pkg/captcha/gate.go` `validateGateValue`).
- `pkg/bouncer/bouncer_serve_captcha.go` `handleCaptchaKindServeHTTP`: calls `Check` when a captcha is due.
- `pkg/bouncer/bouncer_serve_ratelimit.go` `serveRateLimit`: calls `Check` on every request of a policy with a `captcha` bucket.
- `pkg/captcha/session.go` `ownershipFrom`: the captcha instance identity; it has no store setting.
- `pkg/ratelimit/client.go`, `pkg/decisionstore/redis.go`: the two present Redis clients, each with its own settings (`rateLimitRedis*`, `lapiRedis*`).
- `openspec/specs/core_plugin_middleware_captcha-gate/spec.md` "Captcha grace does not use cache": forbids grace in the cache.

## Desired
- One setting of the captcha chooses how a solved captcha is remembered: the signed cookie, or the client IP in Redis. One or the other, never both.
- With the IP choice, a request from the same IP passes the captcha without a cookie for the grace period, on every Traefik replica that uses the same Redis.
- Settings decide what a visitor gets when that Redis is down, as on the other legs.
- The default is the cookie, with unchanged behavior.

## Affected
- `pkg/configuration`, `pkg/captcha`, `pkg/bouncer`, tests, `docs/`, OpenSpec captcha gate and config validation.

## Out of scope
- An in-memory store by IP.
- Changing the gate cookie, or sharing it across subdomains (PR #306).
- Bans: a stored pass never lets a banned client through.
- Verified crawlers, a fallback when the captcha provider is down.

## Unknowns
- Which Redis settings to use: own ones, or those of LAPI or the rate limit.
- What a request gets when Redis cannot answer.
- What scopes the entries when several captcha instances share a Redis.

## Tensions
- The live spec forbids cache grace. The ask reintroduces grace by IP, so that requirement has to change.
- Everyone behind one address (NAT, CGNAT, VPN) shares the pass. That is the asked behavior and has to be documented.
