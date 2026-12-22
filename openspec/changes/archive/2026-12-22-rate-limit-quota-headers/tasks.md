# Tasks

## 1. Values from the counters

- [x] 1.1 `pkg/ratelimit`: `Status` carries `Limit`, `Remaining`, `Period` and `Reset`; both adapters map them. Verify: new assertions on a sliding-window client (dead Redis, buffered) and in `zzz_e2e_realredis_test.go` for a token bucket with `burst` other than `requests`.
- [x] 1.2 `pkg/ratelimit`: `Charge` sets `Verdict.Quota` from one bucket, when the caller asks for it, and rounds Period and Reset up. Verify: `go test ./pkg/ratelimit` with one case each for: lowest `Remaining`, tie, answering `ratelimit` bucket after a counted one, kept `captcha` bucket, `log` bucket never supplying, skipped bucket, only `log` buckets, counter error after a counted bucket, rounding.

## 2. Setting and policy

- [x] 2.1 `pkg/configuration`, `pkg/ratelimit` `Policy`, `plugin.go`: `rateLimitQuotaHeaders`, default `false`, copied to `Policy.QuotaHeaders`. Document it in `docs/configuration.md` and in the shared-policy lists of `docs/how-it-works.md` and `docs/rate-limit.md`. Verify: the defaults test, the ownership-key test with the new field, a root test that a subscriber's own value is ignored, `go test ./tests/docs`.

## 3. Response headers

- [x] 3.1 `pkg/bouncer`: `serveRateLimit` writes the four headers once, after the counter-error branch. Verify: `go test ./pkg/bouncer` with cases for allowed, 429 (with and without `rateLimitResponseHeaders`), captcha challenge page (no `Retry-After`), setting off, `bypassRateLimit`, unpublished owner, challenge-form POST, counter error with each failure action.
- [x] 3.2 `pkg/bouncer`: tests that a later AppSec ban, ModSecurity block and captcha-rule page carry the headers, and that behind Go's `httputil.ReverseProxy` a backend sending the same name gives two lines, the plugin's first. Verify: `go test ./pkg/bouncer`.
- [x] 3.3 `docs/rate-limit.md`: what each header means per algorithm, which bucket supplies them, when they are absent, retry by `Retry-After`, the buffered-mode view, the duplicate lines. Update "Limits of this version". Update `knowledge/devdocs/core_plugin_ratelimit.md` and delete `knowledge/debt/2026-11-20-rate-limit-ratelimit-response-headers.md`. Verify: `go test ./tests/docs`; no file outside `devstate/` and `openspec/changes/` names the deleted file.

## 4. Real stack

- [x] 4.1 `tests/e2e/real/config/dynamic/rate-limit.yml` and `rate_limit.Tests.ps1`: turn the setting on for `/rate-limit/` (sliding window) and `/rate-limit-token-bucket/`; assert the four headers on an allowed and on a denied response of each, and none on `/rate-limit/health` and on `/rate-limit-down-local/`, which counts with the setting off. Verify: `rate_limit.Tests.ps1` passes against the stack, locally or in CI.
- [x] 4.2 Integration check: `golangci-lint run` and the tests of the touched packages pass.
