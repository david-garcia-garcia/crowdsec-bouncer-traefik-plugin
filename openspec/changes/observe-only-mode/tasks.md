# Tasks

Decisions are numbered in `design.md`. Run only the touched packages while working. Tests are `zzz_*_test.go`. Docs, devdocs and specs describe the present in an impersonal voice.

## 1. Remove the bucket action `log`

- [x] 1.1 `pkg/ratelimit`, `pkg/bouncer`: delete `ActionLog`, `ExceededBucket`, `Verdict.Exceeded` and the INFO line (design 8). Tests that used a `log` bucket for something else use a `ratelimit` bucket under its limit. Verify: `go test ./pkg/ratelimit ./pkg/bouncer ./pkg/configuration` passes, a test shows that `log` fails with an error that lists `ratelimit` and `captcha`, and a search for `ActionLog|Exceeded` in `pkg` finds nothing of it.
- [x] 1.2 `docs/rate-limit.md`, `docs/configuration.md`, `knowledge/devdocs/core_plugin_ratelimit.md`: no `log` action. Verify: `go test ./tests/docs` passes.

## 2. Leg states always on

- [x] 2.1 `pkg/configuration`, `pkg/bouncer`: delete the setting and the "off" branch of every exit (design 3). Delete `pkg/configuration/zzz_leg_states_test.go`. Verify: a search for `LegStates` in `pkg` finds only the record and its helpers; without a header name a request allocates nothing for the header.
- [x] 2.2 Unit tests: the leg-state fixture keeps two modes, with and without a header name; exact values elsewhere gain the states or are read by key when the states are not the subject. Verify: `go test ./pkg/... .` passes, with one test for each scenario changed in `core_plugin_middleware_bouncer`.
- [x] 2.3 Docs and devdocs that name the setting or say that a passing request has no header (list in `explore.md`, Call sites). `docs/how-to/verdict-in-access-logs.md` loses its two-column split. Verify: `go test ./tests/docs`, and no `LegStates` in `docs`, `knowledge/devdocs`, `examples`, `.traefik.yml`, `README.md`.
- [x] 2.4 Measure on the e2e Traefik image what a configuration with `bouncerRemediationHeadersLegStates: false` does: start, log lines, and the header. Verify: the result is added to `knowledge/research/ext_traefik_plugins_config-decode` and to the migration note of the PR. Measured on the v3.8.3 release binary, not on the Docker image.

## 3. Observe core

- [x] 3.1 `pkg/configuration`: the five booleans, default `false`. Verify: a test shows the defaults and that they do not enter any instance identity.
- [x] 3.2 `pkg/bouncer`: mode per step, the per-request record, `m=observe`, and the four writers (design 1, 2, 3). `handleBanStatusServeHTTP` returns a boolean. Verify: one table test, a row per writer, enforcing and observing. Observing asserts that `next` is called and that there is no status, body, cookie, `Retry-After`, drop or siteverify call. All existing tests pass unchanged with the settings off.
- [x] 3.3 Startup WARN. Verify: one test per scenario of "A router that observes says so at startup".
- [x] 3.4 `docs/configuration.md`: the five settings, with the note that CrowdSec may still ban from AppSec or ModSec events. Verify: `go test ./tests/docs`.

## 4. Observe per step

Each task has one test per scenario of its requirement in `core_plugin_middleware_observe-only`.

- [x] 4.1 LAPI and the rate limit: verdicts, failure, backoff, Redis cache failure, counters, `Retry-After`. Verify: header, metrics and charged buckets.
- [x] 4.2 Action rules in global mode, with `bypass*` of other rules, and the `captcha` rule against AppSec verdicts. Verify: ModSec runs after an observed `captcha` rule.
- [x] 4.3 AppSec: verdicts, failure, backoff, the challenge prefix (design 7). Verify: nothing under the prefix reaches `next`.
- [x] 4.4 ModSec: block, failure, backoff, 413 (design 4). Verify: the sidecar connection is reused after an observed block, and the application gets the same hash for an 8 MB body with and without `Content-Length`, on HTTP/1.1 and HTTP/2.
- [x] 4.5 The 502, and the connection errors that stay in every mode (design 5). Verify: an observed verdict before a 400 or 499 leaves no `m`.
- [x] 4.6 Captchas: solved visitors in gate modes `cookie` and `ip`, downgrade, widget asset, and the leftover form (design 6). Verify: no redirect loop with an enforcing captcha leg, and an ordinary POST reaches the application whole.
- [x] 4.7 Cost. Verify: `BenchmarkServeHTTP_legStates` with nothing observing and with global observe; report ns and allocations against `origin/master`.

## 5. Documentation of the observe mode

- [x] 5.1 A how-to to try the plugin on production traffic: turn it on, read `m=observe` in the access log, move leg by leg to enforcing. It states that other routers and LAPI still enforce bans CrowdSec creates from observed AppSec or ModSec events, and that the body read deadline still answers 400. Verify: `go test ./tests/docs`.
- [x] 5.2 `docs/how-to/verdict-in-access-logs.md` (`m`, `r=unchecked`, examples), `docs/failure-modes.md`, `docs/rate-limit.md`, `docs/modsecurity.md`, and the devdocs of the touched packages. Verify: every header in the docs is one that a test asserts.

## 6. Real stack

- [ ] 6.1 E2e assertions of passing requests become `a=pass` with the states, and exact values gain them, in `tests/e2e/real` and `tests/e2e/mock`. The two configurations that set the removed key lose it. Verify: the touched files pass locally. Edits done. The Pester files have not run: the local Docker engine runs Windows containers. CI runs them on Yaegi v1.
- [ ] 6.2 `/rate-limit-log/` becomes a router with `bouncerRateLimitObserveOnly`, and the routes and cases of "Real stack covers the observe mode" are added. Verify: they pass on Yaegi v1 and on Yaegi v2 (scratch copy of the stack, not committed), and `Assert-PesterDomainPartition` passes. Edits done and the partition passes. The Pester file has not run, for the same reason. The same routes were exercised on the Traefik v3.8.3 binary with mock LAPI and WAF servers, on Yaegi v1 and v2.
- [x] 6.3 `openspec validate observe-only-mode` passes, and `gofmt` and `go vet` are clean.

## Workflow follow-up

- The full `go test ./...` and CI run once at the end of code review.
- The PR and the squash commit carry the migration note of `proposal.md` and are marked as breaking.
