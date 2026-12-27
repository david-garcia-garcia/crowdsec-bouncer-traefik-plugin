# Design

## Amendment: the setting belongs to the router

Decided by the owner on 2026-12-27, after review. The setting is `bouncerCaptchaGateCookieDomains`, read by the router that serves the solve. A captcha (provider, keys, secret, page) is usually shared by several sites, while the domains belong to each site; on the captcha owner, adding a site would mean editing the shared list and rebuilding the shared captcha.

This replaces what the sections below say about `captchaGateCookieDomains`: `bouncer.New` reads the normalized list and passes it to `Client.ServeHTTP`, `Client` holds no list, the list is not on the ownership key (so the instance-slots delta is dropped), and validation runs on every middleware. The matching helper, the limit of 10 and the entry rules are unchanged.

## Context

See `proposal.md` for the motivation and the specs for the behaviour. The constraints that shape the approach:

- The signed value holds no host, so a cookie is already valid on every host whose middleware has the same `captchaGateSecret`. Only the cookie's scope is missing.
- `http.SetCookie` silently drops a `Domain` it considers invalid (`knowledge/research/std_go_net-http_cookie-domain/notes.md`).
- A browser sends a host-only and a `Domain` cookie of one name together, usually the older one first, and servers should not rely on the order (`knowledge/research/ext_http_cookies_domain-scope/notes.md`).
- `go.mod` says Go 1.22, so `Request.CookiesNamed` (1.23) is not available. The code runs under Yaegi.

## Goals / Non-Goals

**Goals:**

- One normalizer, read by validation, the ownership key and the client.
- The same `Set-Cookie` header and the same ownership key when the list is empty.

**Non-Goals:**

- Changing the signature of `Client.New`, or the format of the signed value.

## Decisions

### Normalizer and validation: one function in `pkg/configuration`

`CaptchaGateCookieDomainList(cfg) ([]string, error)` trims, lower-cases, checks, de-duplicates and sorts. It has the shape of `CaptchaSiteverifyHTTPTimeoutDuration`: `validateEnabledCaptchaSettings` uses the error, `ownershipFrom` and `newOwnerClient` use the value. An empty list gives nil.

The function has its own checks for blank, no dot, leading or trailing dot, and IP address. The rest goes to `(&http.Cookie{Name: …, Domain: d}).Valid()`, the check `http.SetCookie` applies, so an accepted entry is always written. A hand-written pattern was rejected: it would be a second copy of that rule and could disagree with it.

### Domain selection: one helper in `pkg/captcha/gate.go`

The helper takes the list and the request, reads `req.Hostname()` (lower case, no port), and returns the shortest entry that equals it or that it ends with after a dot; otherwise `""`. `setGateCookie` writes the result to `Domain`, and an empty `Domain` writes no attribute.

`Hostname()` removes one trailing dot, so the helper compares the raw `req.Host` for that case only and returns `""`. A browser on `app.example.com.` drops a cookie with `Domain=example.com`, and the visitor would be challenged in a loop.

`Client` gets the list as a field set in `newOwnerClient` after `New`, like `middlewareName`. About 18 tests call `Client.New` with positional arguments.

### Check: one loop with a limit of 10

`Check` ranges over `req.Cookies()`, skips other names, validates each gate cookie, and stops at the first valid one or after 10. The loop replaces `gateCookieValue`.

- 10 is above what the plugin can produce: one host-only cookie plus one per parent domain, and more than one domain cookie only when the list changed within a grace period.
- The limit bounds the HMAC work per call: about 0.8 µs each compiled and 1.8 µs under Yaegi v0.16.3.
- Reading the last cookie first was rejected, because the order is not guaranteed.

### Identity: one `omitempty` field

`ownership` gets the normalized list with `omitempty`, so an empty list keeps the present hash.

### e2e: the mock scenario `captcha`

The scenario's router matches on path, so any host reaches it. curl with `--resolve` and a cookie jar plays the browser across `app.example.com`, `api.example.com` and `apiexample.com`. The existing steps use `127.0.0.1`, which matches no entry, so they keep covering the host-only cookie. A second scenario or a Pester test was rejected: the Pester suite has no cookie jar per host and would add nothing.

## Risks / Trade-offs

- [The cookie reaches every subdomain, also those not behind the plugin, and carries the client IP when `captchaGateBindIp` is true] → The setting is opt-in and the docs state it.
- [Another subdomain can plant 10 or more cookies of this name and hide the valid one] → The result is a new challenge, never a pass. One planted cookie is enough for that today.
- [A public suffix such as `co.uk` passes validation and browsers drop the cookie] → Documented. No list is bundled.
- [A `Secure` domain cookie set over HTTPS makes browsers ignore the cookie that a plain HTTP host of that domain sets later] → Documented: serve all the hosts over HTTPS.
- [curl is not a browser: the e2e does not prove cookie order, `SameSite` or preflight behaviour] → Those were measured on Edge and are in the research packets.

## Migration Plan

The setting is opt-in. Emptying the list restores host-only cookies, and domain cookies already issued stay valid until they expire.

Rollback to a version without this change: a valid domain cookie still passes, because the signed value is the same. That version reads only the first gate cookie, so a domain cookie that became invalid (IP or secret changed) can hide a newer host-only one, and the visitor is challenged until the domain cookie expires (`captchaGracePeriodSeconds`). The same applies to old replicas during a rollout.

Persistent storage: none is written or changed. The change adds no field to a stored record, and the value kept by the browser has the same format, so there is no red flag.
