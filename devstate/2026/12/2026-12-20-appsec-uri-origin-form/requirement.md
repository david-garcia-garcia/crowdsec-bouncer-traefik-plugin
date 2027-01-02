# Requirement
IssueKey: 2026-12-20-appsec-uri-origin-form

Source: owner-approved caller spec (issueHost local), copied in full below. Grounded sections follow the spec.

---

# Send the AppSec URI in origin-form so CrowdSec 1.8.3 stops dropping every AppSec request

## Upstream origin
- Upstream PR: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/463 (commit b4a19f92, "send the AppSec URI in origin-form")
- Upstream issue: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/462
- The delivery card MUST cite both links in its Motivation.

## Problem
For every request it sends to AppSec, the plugin sets `X-Crowdsec-Appsec-Uri` to an absolute URL (`scheme://host/path?query`): `pkg/appsec/query.go` calls `req.AbsoluteURL()`, built in `pkg/clientrequest/request.go` (`absoluteURL`). Fork PR #177 (commit 33548dac) chose this so CrowdSec would set `Secure` on the `__crowdsec_challenge` cookie (CrowdSec decides with `request.URL.Scheme == "https"`, `pkg/appsec/challenge/challenge.go:956` on v1.8.3).

CrowdSec v1.8.3 (released 2026-12-07) parses that header with `url.ParseRequestURI` and records `ProtocolErrorMalformedURI` ("unexpected scheme") when the result has a scheme (`pkg/appsec/request.go:610-622`). The AppSec runner then drops the request (`pkg/acquisition/modules/appsec/appsec_runner.go:189-190`, `dropProtocolError`) unless a `pre_eval` hook allows it with `AllowProtocolError`. CrowdSec v1.8.2 used `url.Parse` and did not check.

## Evidence (measured 2026-12-20)
Real e2e (`tests/e2e/real`) on origin/master 8ea3178b, only change: image `crowdsecurity/crowdsec:v1.8.2` -> `v1.8.3`, running `appsec.Tests.ps1` + `origin_scheme.Tests.ps1`: 11 passed, 6 failed, all with 403 instead of 200/404 (benign request, challenge page, visitor with valid challenge cookie, 404 on an allowed challenge path, LAPI-disabled route, AppSec rate-limit budget). The same commit is all green in CI on v1.8.2. CrowdSec logged 59 times `protocol error malformed_uri (unexpected scheme "http"), dropping request`, followed by `WAF block: protocol error: malformed_uri` and an LAPI alert. The origin_scheme tests only passed because their `pre_eval` `GrantChallengeCookie` hook resolves before the protocol-error check.

## Owner decision (2026-12-20)
1. Send `X-Crowdsec-Appsec-Uri` in origin-form: path + query (what `url.URL.RequestURI()` gives on the client-request snapshot: Path, RawPath, RawQuery). Add a method on `clientrequest.Request` for it; keep the existing scheme token (`Scheme()`), which other code uses.
2. Keep the `Secure` guarantee of #177 in the bouncer: when relaying `decision.UserCookies` to the client (`pkg/bouncer/bouncer_serve_appsec_verdict.go`, handleAppsecResponseServeHTTP), add `; Secure` when `req.Scheme() == "https"` and the cookie does not already carry Secure. This must work whatever CrowdSec version answers (1.7, 1.8.2, 1.8.3).
3. Move the real e2e stack to `crowdsecurity/crowdsec:v1.8.3` (single version, no matrix) in `tests/e2e/real/config/docker-compose.test.yml`, and make the whole AppSec domain pass on it.
4. Do NOT open an issue on crowdsecurity/crowdsec.

## Tests that pin today's absolute form (must change)
- `Test_appsecQuery_originFormURIUsesConstructorScheme` (pkg/appsec/zzz_query_test.go)
- `TestAbsoluteURL_*` (pkg/clientrequest/zzz_request_test.go) - keep if AbsoluteURL stays used elsewhere, else adapt
- `assertChallengeCookieSecure` (pkg/bouncer/zzz_dual_cookie_secure_test.go) - must keep proving Secure under https proto / TLS and no Secure under http, now produced by the bouncer
- e2e `tests/e2e/real/origin_scheme.Tests.ps1` + `config/appsec-configs/e2e-origin-scheme-grant.yaml` (its comment says CrowdSec sets Secure from the URI scheme; that is no longer how it works)

## Expected proof
- Unit: the AppSec request carries origin-form for HTTP/1.1 origin-form and absolute-form requests, HTTP/2, query strings, encoded paths (RawPath); cookies relayed from AppSec get `Secure` only under https and are not doubled.
- Real e2e on CrowdSec v1.8.3: the full `appsec` Pester domain green (appsec, captcha, bypass_captcha, rate_limit*, origin_scheme, redis_cache), and the `modsec` domain files that use AppSec (waf_dual, waf_backoff) green.

## Out of scope
Other upstream review items (headers filter, no-store, body reading, timeouts) are separate tickets.

---

## Current (code)
Measured on origin/master 8ea3178b.

- AppSec URI header: `pkg/appsec/query.go:251` sets `X-Crowdsec-Appsec-Uri` from `req.AbsoluteURL()`.
- Absolute URL snapshot: `pkg/clientrequest/request.go:121` (`absoluteURL`) builds `scheme://host/path?query` from the constructor scheme, `URL.Host` else `Request.Host`, `URL.Path`, `URL.RawPath`, `URL.RawQuery`; stored by `New` (`request.go:50`) and returned by `AbsoluteURL()` (`request.go:89`).
- Only Go consumer of `AbsoluteURL()` outside tests: `pkg/appsec/query.go:251` (grep over `pkg/`).
- Origin-form getter (path + query) on `clientrequest.Request`: not found.
- Scheme token: `pkg/clientrequest/request.go:74` (`Scheme()`); also read by the captcha gate cookie at `pkg/captcha/gate.go:87` (`req.Scheme() == "https"` sets Secure).
- AppSec cookie relay: `pkg/bouncer/bouncer_serve_appsec_verdict.go:84-85` copies each `decision.UserCookies` entry to `Set-Cookie` unchanged; no Secure handling in the bouncer.
- Unit test pinning absolute form on the AppSec request: `pkg/appsec/zzz_query_test.go:575` (`Test_appsecQuery_originFormURIUsesConstructorScheme`).
- Unit tests pinning `AbsoluteURL`: `pkg/clientrequest/zzz_request_test.go:93`, `:105`, `:120` (`TestAbsoluteURL_*`).
- Unit test of challenge cookie Secure: `pkg/bouncer/zzz_dual_cookie_secure_test.go:62` (`assertChallengeCookieSecure`); its fake AppSec parses `X-Crowdsec-Appsec-Uri` and adds `; Secure` itself when the scheme is https (line 65-69), so Secure today comes from the fake, not from the bouncer.
- Real e2e CrowdSec image: `tests/e2e/real/config/docker-compose.test.yml:646` (`crowdsecurity/crowdsec:v1.8.2`). This one compose file serves every Pester domain (`tests/e2e/real/PesterDomains.ps1`, CI matrix `lapi, appsec, lifecycle, modsec` in `.github/workflows/e2e.yml:60`).
- AppSec Pester domain files: `tests/e2e/real/PesterDomains.ps1:26-35` (appsec, captcha, bypass_captcha, rate_limit, rate_limit_shared, rate_limit_captcha, origin_scheme, redis_cache). ModSec domain: `PesterDomains.ps1:39-43` (modsec, waf_dual, waf_backoff).
- e2e Secure test: `tests/e2e/real/origin_scheme.Tests.ps1`; its grant hook `tests/e2e/real/config/appsec-configs/e2e-origin-scheme-grant.yaml:1-2` comments that CrowdSec sets Secure from the URI scheme.
- Mock AppSec in the mock e2e stack: `tests/e2e/mock/mocklapi/main.go:219-250` picks verdicts with `strings.Contains` on `X-Crowdsec-Appsec-Uri`, so it reads origin-form and absolute-form alike.
- Devdocs describing today's contract: `knowledge/devdocs/core_plugin_appsec.md:52` (header from `req.AbsoluteURL()`), `knowledge/devdocs/core_plugin_clientrequest_inbound-request.md:6,13,23,29,34,55` (AbsoluteURL snapshot and its consumers).
- Research note on CrowdSec Secure-from-scheme: `knowledge/research/ext_crowdsec_appsec_bot-detection/notes.md:71-75` (pinned to CrowdSec v1.8.0 source, `url.Parse`).
- CrowdSec v1.8.3 `url.ParseRequestURI` / `ProtocolErrorMalformedURI` / `dropProtocolError` behavior: not found in this tree (vendor source; cited by the spec, not measured here).

## Out of scope
- Other upstream review items (headers filter, no-store, body reading, timeouts): separate tickets (spec).
- Opening an issue on crowdsecurity/crowdsec (spec, owner decision 4).
- A CrowdSec version matrix in e2e (spec: single version).
- CrowdSec image tags in `examples/*/docker-compose.yml`, `docker-compose.yml`, `docker-compose.local.yml` (v1.7.8 / v1.8.2): not named by the spec.
- Changing the captcha gate cookie (`pkg/captcha/gate.go`), which already sets Secure from `req.Scheme()`.
- Rewriting attributes other than Secure on relayed AppSec cookies (SameSite, Domain, Path).

## Unknowns
- Exact CrowdSec v1.8.3 behavior (ParseRequestURI rejection, drop path, challenge.go Secure check line): cited by the spec from vendor source; explore should confirm against the v1.8.3 tag (`skill:opd-research`).
- Whether CrowdSec v1.8.3 with an origin-form URI still emits cookies or challenge pages that differ from v1.8.2 in ways the AppSec Pester files assert (cookie attributes, challenge HTML).
- Whether the `lapi` and `lifecycle` Pester domains stay green on v1.8.3: the compose change moves them too, and the spec measured only appsec + origin_scheme.
- Whether `AbsoluteURL()` keeps any consumer after the change; if not, whether to remove it and its tests (spec: "keep if AbsoluteURL stays used elsewhere, else adapt").
- How to detect an existing Secure attribute robustly (case-insensitive attribute token, not a substring of a value) and whether CrowdSec ever sends cookies already marked Secure.
- Whether a CrowdSec pre_eval hook or AppSec config in `tests/e2e/real/config/appsec-configs/` relies on `req.URL.Scheme` or `req.URL.Host` from the URI header (the origin-scheme grant filters on `req.URL.Path` only).

## Tensions
- Spec vs devdocs: `knowledge/devdocs/core_plugin_appsec.md:52` and `core_plugin_clientrequest_inbound-request.md:34` state the header carries `AbsoluteURL()`; the spec changes it to origin-form. Devdocs must follow (devdocsimpact).
- Spec vs research note: `knowledge/research/ext_crowdsec_appsec_bot-detection/notes.md:73-75` records that origin-form gives no Secure from CrowdSec (true, and the reason #177 chose absolute form); the new design moves Secure into the bouncer, so the note's conclusion no longer drives the design.
- Spec vs unit test: `assertChallengeCookieSecure` currently proves Secure produced by a fake AppSec reading the URI scheme; the spec requires it to prove Secure produced by the bouncer.
- Spec scope ("make the whole AppSec domain pass") vs shared compose file: bumping the image also changes the stack for `lapi`, `lifecycle`, `modsec` domains in CI.
- Fork history: fork PR #177 (commit 33548dac) chose absolute form deliberately; the upstream fix (maxlerebourg PR #463 / issue #462) reverts to origin-form. No `RETHINK` PR comments exist (stub PR #249 is new).
