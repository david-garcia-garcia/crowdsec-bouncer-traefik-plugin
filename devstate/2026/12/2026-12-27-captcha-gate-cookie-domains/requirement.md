# Requirement
IssueKey: 2026-12-27-captcha-gate-cookie-domains

The caller spec follows in full. The grounded sections come after it.

## Caller spec

Title: Share a solved captcha across subdomains.

Problem: a captcha decision (by IP, for example) applies to every host behind the plugin, but the gate cookie `crowdsec_captcha_gate` is set without `Domain`, so the browser returns it only to the host where the captcha was solved. The visitor solves one captcha per subdomain. A page on `app.example.com` that calls `api.example.com` with fetch receives challenge HTML it cannot solve.

Facts read in the code at 5219885c (re-check on origin/master):
- `pkg/captcha/gate.go`: the signed payload is version, issue time, bind flag and IP. It holds no host, so a cookie already validates on any host with the same `captchaGateSecret`. Only `setGateCookie` lacks `Domain`.
- `gateCookieValue` uses `r.Cookie`, which returns only the first cookie of that name.
- `pkg/captcha/session.go` carries the captcha settings that identify a shared captcha instance.

Ask:
1. New optional list setting `captchaGateCookieDomains` (e.g. `[example.com, example.org]`), default empty. Empty keeps the present behaviour exactly: host-only cookie.
2. When a captcha is solved, set cookie `Domain` to the shortest listed domain that equals the request host or is a suffix of it after a dot (case-insensitive, port ignored). `apiexample.com` does not match `example.com`. No match: host-only cookie.
3. Accept the request if ANY cookie named `crowdsec_captcha_gate` validates, not only the first. Otherwise an older invalid host-only cookie (secret or IP changed) can hide the new domain cookie and loop the visitor on the challenge. Bound the work per request: an attacker can send many cookies.
4. Validate at startup with an error naming the setting: reject empty entries, entries without a dot, IP addresses, and entries with scheme, port, path or wildcard. No public suffix list is bundled; document that a public suffix such as `co.uk` makes browsers drop the cookie, so the visitor is challenged again.
5. The setting is part of the captcha instance identity, and belongs to the middleware with `captchaEnabled: true`, like the other captcha settings.
6. Docs: the configuration reference and captcha page. State: hosts must share `captchaGateSecret`; it does not work across unrelated domains; the cookie is sent to every subdomain, including ones not behind the plugin, and contains the client IP when `captchaGateBindIp` is true; cross-origin fetch needs `credentials: 'include'`.
7. Tests: domain selection, startup validation, multiple cookies (invalid first, valid second), unchanged cookie when the list is empty, and an end-to-end check across two subdomains if the existing captcha e2e allows it.

Out of scope: signing the host into the payload, sharing across unrelated domains, a public suffix list, changing IP binding or the grace period.

Prior art: AWS WAF token domain lists, https://docs.aws.amazon.com/waf/latest/developerguide/waf-tokens-domains.html. No upstream issue or PR is known; `opd-prepare`/explore may search `maxlerebourg/crowdsec-bouncer-traefik-plugin` and cite one if it exists.


## Problem
A captcha solved on one host is not honoured on another host of the same domain, because the browser sends the gate cookie back only to the host that set it.

## Current (code)
Paths are in the tree at `84c47ec3` (`origin/master`). The caller read `5219885c`; the one later commit that touches the captcha area changes documentation only (`docs/captcha.md`), and the caller's facts still hold.

- `captchaGateCookieDomains`: not found. The gate settings are `CaptchaGateBindIP`, `CaptchaGateSecret` and `CaptchaGateSecretFile` in `pkg/configuration/configuration.go` (lines 176-178).
- Cookie issue: `pkg/captcha/captcha.go` `ServeHTTP` calls `mintGateValue` then `setGateCookie` (`pkg/captcha/gate.go`), which sets name, value, `Path=/`, `MaxAge`, `HttpOnly`, `SameSite=Lax`, and `Secure` on scheme `https`. No `Domain`.
- Signed payload: `pkg/captcha/gate.go` `mintGateValue` signs version, issue time, bind flag and IP. No host.
- Cookie check: `pkg/captcha/captcha.go` `Check` validates the single value from `gateCookieValue` (`pkg/captcha/gate.go`), which uses `r.Cookie` and so reads the first cookie of that name.
- Limit on the number of gate cookies checked per request: not found.
- Request host: `pkg/clientrequest/request.go` `Hostname()` returns the host without port, without one trailing dot, in lower case.
- Startup validation: `pkg/configuration/configuration.go` `validateEnabledCaptchaSettings` runs only with `captchaEnabled: true` and rejects an empty gate secret. Validation of a domain list: not found.
- Captcha instance identity: `pkg/captcha/session.go` `ownership` / `ownershipFrom` / `OwnershipKey`. `newOwnerClient` passes the settings to `Client.New`.
- Documentation: `docs/captcha.md` line 25 says the cookie is valid for one host name. `docs/configuration.md` has `captchaGateSecret` and `captchaGateBindIp` (lines 987-997). `docs/middleware-architecture.md` line 195 lists the captcha settings that belong to the shared instance.
- End-to-end captcha: `tests/e2e/real/captcha.Tests.ps1` and `tests/e2e/mock/scenarios/captcha/run.sh` solve a captcha and replay the cookie by hand. Their captcha routers match on path, not host. A check across two hosts: not found.

## Desired
Items 1 to 7 of the caller spec above, unchanged.

## Affected
- `pkg/captcha/gate.go`, `pkg/captcha/captcha.go`, `pkg/captcha/session.go`
- `pkg/configuration/configuration.go`
- `docs/configuration.md`, `docs/captcha.md`, `docs/middleware-architecture.md`
- `openspec/specs/core_plugin_middleware_captcha-gate/spec.md`, `openspec/specs/core_plugin_middleware_config-validation/spec.md`
- `knowledge/devdocs/core_plugin_middleware_captcha-gate.md`
- `tests/e2e/real/captcha.Tests.ps1` or `tests/e2e/mock/scenarios/captcha/`

## Out of scope
The caller's own list is in the spec above. Also not taken:
- Answering a CORS preflight or adding CORS headers to the challenge page.
- Changing `SameSite`, `Secure`, `Path` or the cookie name.
- Expiring or deleting an older host-only cookie in the browser.

## Unknowns
- How many cookies named `crowdsec_captcha_gate` one request may have checked. The caller asks for a bound and gives no number.
- Whether a cookie rejected only because of that bound can hide a valid one, and in which order browsers send a host-only and a domain cookie of the same name.
- Whether list entries are normalised (upper case, surrounding spaces, a leading dot, a trailing dot, duplicates) or rejected. The caller names only empty entries, entries without a dot, IP addresses, scheme, port, path and wildcard.
- Whether two lists that differ only in order or case are one instance identity.
- Whether Go's `http.SetCookie` under Yaegi writes the `Domain` attribute as given for every entry that passes startup validation. It drops a domain it considers invalid.
- Whether a cross-origin fetch that triggers a CORS preflight works. Browsers send no cookies on the preflight, so a captcha decision could still challenge the `OPTIONS` request even with `credentials: 'include'`.
- Whether the test harness can check two subdomains by sending a `Host` header. Replaying a cookie by hand does not prove that a browser would send it.

## Tensions
- `openspec/specs/core_plugin_middleware_captcha-gate/spec.md` requires "no Domain attribute" on the gate cookie. The ask changes that when the list is set and a domain matches.
- `docs/captcha.md` line 25 states one host name per cookie. With the ask, that is true only when the list is empty or no entry matches.
- The caller's fetch example needs more than the cookie domain: `credentials: 'include'` is named in the ask, the preflight is not (see Unknowns).
- With `captchaGateBindIp: true` (the default) the domain cookie carries the client IP to every subdomain, including hosts not behind the plugin. The ask documents this and does not change it.

## Prior art
- AWS WAF token domain lists: https://docs.aws.amazon.com/waf/latest/developerguide/waf-tokens-domains.html
- Upstream search of `maxlerebourg/crowdsec-bouncer-traefik-plugin` on 2026-12-27: no issue or PR found that asks to share a solve across subdomains. Issue #353 (open) asks for the solve to be tied to IP and cookie, which is related to the gate cookie but is not this ask.
