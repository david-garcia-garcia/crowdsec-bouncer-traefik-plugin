## 1. Origin-form URI on the inbound request and the AppSec hop

- [x] 1.1 `pkg/clientrequest/request.go`: add the `originFormURI` snapshot and `OriginFormURI()` getter (design decision 1); remove `absoluteURL` (field, helper) and `AbsoluteURL()`; update the type, `New`, and package doc comments. Verify: `go build ./...` and `grep -rn AbsoluteURL --include=*.go .` returns nothing.
- [x] 1.2 `pkg/clientrequest/zzz_request_test.go`: replace `TestAbsoluteURL_*` with `TestOriginFormURI_*` (origin-form target, absolute-form target ignores scheme and both hosts, empty path gives `/`, query kept, `RawPath` `/a%2Fb` kept, `//x/y` stays a path, nil `URL` gives `/`, later `URL.Path` edit does not change the snapshot). Verify: `go test ./pkg/clientrequest/`.
- [x] 1.3 `pkg/appsec/query.go`: set `X-Crowdsec-Appsec-Uri` from `req.OriginFormURI()`. Replace `Test_appsecQuery_originFormURIUsesConstructorScheme` in `pkg/appsec/zzz_query_test.go` with cases for origin-form, absolute-form (`URL.Scheme`/`URL.Host` set), HTTP/2 (`ProtoMajor` 2), query string, and encoded path, each asserting the header equals the origin-form value and has no scheme or host; keep the `X-Crowdsec-Appsec-Host` assertion. Verify: `go test ./pkg/appsec/`.
- [x] 1.4 Devdocs: `knowledge/devdocs/core_plugin_clientrequest_inbound-request.md` (Language term for the origin-form URI instead of AbsoluteURL, How to use, Gotchas) and `knowledge/devdocs/core_plugin_appsec.md` (URI header line). Present tense only. Verify: `grep -n AbsoluteURL knowledge/devdocs` returns nothing.

## 2. Secure on relayed AppSec cookies

- [x] 2.1 `pkg/bouncer/bouncer_serve_appsec_verdict.go`: unexported helper next to the relay (design decision 4), called once per `decision.UserCookies` entry in `handleAppsecResponseServeHTTP` with `req.Scheme() == "https"`. Verify: `go build ./...`.
- [x] 2.2 `pkg/bouncer/zzz_dual_cookie_secure_test.go`: the stub in `assertChallengeCookieSecure` always returns `__crowdsec_challenge=e2e; Path=/; HttpOnly` and ignores the URI; keep the https-proto, TLS-fallback, and http-proto-with-TLS expectations. Add raw-header cases: `; secure` under https stays one token; `Secure` under http is kept; `v=Secure; Path=/Secure` gets no `Secure` under http and exactly one appended under https; two `user_cookies` give two headers each handled; an empty entry is written unchanged. Add a table test of the helper itself. Verify: `go test ./pkg/bouncer/` and a mutation check (helper returns the entry unchanged → the https cases fail; substring detection → the `v=Secure` case fails).
- [x] 2.3 Devdocs `knowledge/devdocs/core_plugin_appsec.md`: relay bullet states the `Secure` rule and its owner (`req.Scheme()`). Verify: the bullet names the rule and does not mention CrowdSec setting `Secure` from the URI.

## 3. Real e2e on CrowdSec v1.8.3

- [x] 3.1 `tests/e2e/real/config/docker-compose.test.yml`: CrowdSec image `crowdsecurity/crowdsec:v1.8.3`. Rewrite the header comments of `tests/e2e/real/origin_scheme.Tests.ps1` and `tests/e2e/real/config/appsec-configs/e2e-origin-scheme-grant.yaml` (CrowdSec mints `__crowdsec_challenge`; the bouncer adds `Secure` when the client scheme is https) and the 1.8.2 comment in `tests/e2e/real/appsec.Tests.ps1`. Update `knowledge/devdocs/build_e2e_real.md` where it names the running CrowdSec version. Verify: `grep -rn "v1.8.2" tests/e2e/real/config/docker-compose.test.yml` returns nothing.
- [x] 3.2 Run the real e2e on v1.8.3, one domain stack at a time, after `docker compose -f tests/e2e/real/config/docker-compose.test.yml -p crowdsec-bouncer-e2e down -v --remove-orphans`: domains `appsec` (appsec, captcha, bypass_captcha, rate_limit, rate_limit_shared, rate_limit_captcha, origin_scheme, redis_cache), `modsec` (modsec, waf_dual, waf_backoff), `lapi`, `lifecycle`. Verify: every file green; no `malformed_uri` in the CrowdSec container log; stack torn down after each run. A v1.8.3 failure that only a test or config change fixes is fixed here and listed on the card; one that needs product code outside this change goes to `issues.md`.

## 4. Integration checks

- [x] 4.1 `go test ./...` and `go vet ./...` (Go 1.25 local; the touched packages on Go 1.22 if available); `golangci-lint run` if available. Verify: all pass.
- [ ] 4.2 CI on the PR: mock e2e and the four Pester domains green on v1.8.3.
