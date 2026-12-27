# Explore

## Concepts

- `Config` (`pkg/configuration/configuration.go`): gains `CaptchaGateCookieDomains []string` (`captchaGateCookieDomains`). `validateEnabledCaptchaSettings` runs only with `captchaEnabled: true` and is the place for the new check.
- `ownership` (`pkg/captcha/session.go`): the reclaim key of a captcha instance. Gains the normalised list.
- `newOwnerClient` (`pkg/captcha/session.go`): builds `Client` and already sets fields after `Client.New`.
- `Client.ServeHTTP` -> `setGateCookie` (`pkg/captcha/captcha.go`, `gate.go`): the only writer of the gate cookie.
- `Client.Check` -> `gateCookieValue` -> `validateGateValue` (same files): the only reader.
- `clientrequest.Request.Hostname()`: owner of the request host (lower case, no port, no trailing dot).

```
Config list -> validate -> normalised list -> ownership key
                                          \-> Client -> ServeHTTP -> setGateCookie(Domain)
request cookies -> Client.Check (first N named gate cookies) -> validateGateValue
```

Call sites, searched in `*.go` of the whole repo without `vendor`:
- `setGateCookie`: 1. `gateCookieValue`: 1 (`Check`).
- `Client.Check`: 2 (`pkg/bouncer/bouncer_serve_captcha.go:96`, `bouncer_serve_ratelimit.go:60`). One request can run both.
- `Client.New`: 1 in product code, about 18 in tests, all positional. Its signature stays unchanged.
- Nothing removes the cookie: it is forwarded to the backend and to AppSec with the other request cookies. Docs that name it: `docs/captcha.md`, `docs/recaptcha-enterprise.md`, `docs/how-to/test-ban-or-captcha.md`.

Reproduce, with a temporary test in `pkg/captcha` (removed) at `84c47ec3`:
- Cookies `stale, good` (stale bound to another IP): `Check` is false. `good, stale`: true.
- Gate cookie: `Path=/; Max-Age=3600; HttpOnly; SameSite=Lax`, no `Domain`.
- `OPTIONS` with `Access-Control-Request-Method`: 200 `text/html` challenge, no CORS headers.

Outside facts: `knowledge/research/ext_http_cookies_domain-scope`, `knowledge/research/std_go_net-http_cookie-domain`.

## Decisions

- One function in `configuration` normalises and validates the list; startup validation, the ownership key and the client all use its result.
- Syntax check: own rules for empty, no dot, leading dot, trailing dot and IP, then `(&http.Cookie{Name: gate, Domain: d}).Valid()`, which applies the check `http.SetCookie` uses to drop a domain.
- `Client` receives the list as a field set after `New`, like `middlewareName`. `Client.New` keeps its signature.
- Domain selection reads `req.Hostname()`.
- `Check` loops over `req.Cookies()` and stops at the first valid value or after 10 gate cookies. `Request.CookiesNamed` needs Go 1.23; `go.mod` says 1.22.
- Rejected: a hand-written domain regexp (a second copy of the net/http rule); reading cookies last to first (RFC 6265 says servers should not rely on order); expiring the old host-only cookie (out of scope, not needed once any cookie counts); answering preflights (out of scope).
- Live contract: `core_plugin_middleware_captcha-gate` (modified: "no Domain attribute" becomes conditional, any cookie validates), `core_plugin_middleware_config-validation` (added).

## Open questions

- Q: How many gate cookies does one request get checked, and can the limit hide a valid one?
  Rank: additive incidental — new bound in the one reader; the caller asks for a bound without a number
  Decision: assumed — 10. The plugin sets `Path=/` only, so a browser holds at most one host-only cookie plus one per parent domain: 4 for a host of 4 labels, and only if the list changed within one grace period. Edge sends older cookies first, so the newest is last but well inside 10. Ten foreign cookies of this name (another subdomain can plant them) still hide it: the result is a new challenge, never a pass. One such cookie is enough for that today. Cost: 0.8 us per HMAC compiled, 1.8 us under Yaegi v0.16.3.
  By: explore
- Q: Are list entries normalised or rejected?
  Rank: additive asked — new setting; caller spec item 4
  Decision: assumed — trim, lower-case, drop duplicates, sort. Reject everything else malformed, including a leading or trailing dot, `_`, non-ASCII names (write punycode) and a comma inside an entry. Siblings trim and lower-case (`canonicalFilterWords`, `CanonicalStreamScopes`), but they drop blanks; the caller asks to reject them here. A leading dot would work in net/http; it is rejected so that one spelling exists. A trailing dot passes net/http and no browser would match it.
  By: explore
- Q: Do two lists that differ in case, order or duplicates name one captcha instance?
  Rank: additive incidental — new field on the ownership key; no criterion names order
  Decision: resolved — yes. The key uses the normalised list, like `lapiOrigins` and `sortedCopy(LapiRedisReadHosts)`. The field has `omitempty`, so an empty list keeps the present key.
  By: explore
- Q: Does `http.SetCookie` write `Domain` for every entry that passes validation, also under Yaegi?
  Rank: additive asked — new validation; caller spec item 4
  Decision: resolved — yes. 24395 accepted values out of 3 million random strings were all written unchanged. 25 probe values give the same result compiled (Go 1.25.6) and under Yaegi v0.16.3, the version in Traefik v3.7.19. Yaegi v2 was not run; both calls are compiled standard library code there too.
  By: explore
- Q: Does a cross-origin `fetch` that needs a CORS preflight work?
  Rank: additive incidental — documentation only; the requirement puts preflights out of scope
  Decision: resolved — not by this change alone. In Edge the preflight carries no cookie, the plugin answers it with the 200 challenge page and the `fetch` fails. Without a preflight, `credentials: 'include'` sends the cookie. The docs state that limit. Two workarounds were run on Traefik v3.8.3 with Yaegi v2, with curl and with a page in headless Edge: a Traefik `headers` middleware with CORS settings listed before this plugin, and a `bouncerActionRules` rule with `method: "^OPTIONS$"` and `bypassCaptcha`. With both, the preflight passes, the call without a cookie is still challenged, and the call after a solve on the sibling host reaches the backend. The docs name the rule only: it needs no second copy of the CORS settings when the application already answers preflights.
  By: implement
- Q: Who owns the request host, and what about a host written with a trailing dot?
  Rank: additive incidental — reads an existing output; no criterion names the trailing dot
  Decision: assumed — reuse `req.Hostname()`. When the `Host` header has a trailing dot, set a host-only cookie: Edge drops `Domain=example.com` on `app.example.com.`, which would loop the visitor, and keeps a host-only cookie.
  By: explore
- Q: Does an older plugin version or a rollback accept the domain cookie?
  Rank: additive incidental — same payload; no criterion names rollback
  Decision: resolved — yes, the payload does not change, so a valid domain cookie passes on both. One limit after a rollback, or on old replicas during a rollout: the old version reads only the first cookie. A domain cookie that became invalid (IP or secret changed) is sent before the new host-only cookie, and the visitor is challenged until it expires (`captchaGracePeriodSeconds`). For an IP change, `captchaGateBindIp: false` avoids it. Emptying the list on the new version has no such limit. The PR text should say this.
  By: explore
- Q: What happens when hosts of one domain differ in scheme or in captcha settings?
  Rank: additive incidental — documentation only; found in this phase
  Decision: assumed — document two limits. A `Secure` domain cookie set over HTTPS makes the browser ignore the cookie that a plain HTTP host under that domain sets later, so that host keeps challenging: serve all of them over HTTPS. Hosts that list the same domain with different `captchaGateSecret` values overwrite each other's cookie, so the visitor solves again on each change of host. `Secure` handling itself is out of scope. The HTTP case comes from RFC 6265bis and was not run.
  By: explore
- Q: Is an end-to-end check over two hosts feasible, and what does it prove?
  Rank: additive asked — new test steps; caller spec item 7
  Decision: assumed — yes, in `tests/e2e/mock/scenarios/captcha`, with a curl cookie jar and `--resolve` for two hosts. The router matches on path, so any host reaches it. It proves that the plugin under Yaegi emits a `Domain` that a cookie engine returns to a sibling host and not to `apiexample.com`, and that the sibling accepts it. A local curl probe showed that scoping. It does not prove browser behaviour (order, preflight, SameSite). The Pester suite has no cookie jar per host, so it stays unchanged. The scenario passed in a Linux container under Yaegi v1 and v2.
  By: implement
