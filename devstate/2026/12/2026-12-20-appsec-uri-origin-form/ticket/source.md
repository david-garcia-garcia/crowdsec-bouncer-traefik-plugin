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
