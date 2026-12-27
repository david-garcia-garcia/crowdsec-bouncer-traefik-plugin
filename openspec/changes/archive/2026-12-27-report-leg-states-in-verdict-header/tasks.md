# Tasks

Spec ids, all folds: `core_plugin_middleware_bouncer`, `core_plugin_lapi_failure-action`, `core_plugin_ratelimit_client`, `core_plugin_modsecurity_inspect`, `core_plugin_middleware_captcha-routing`, `core_plugin_middleware_captcha-widget`, `core_plugin_ratelimit_buckets`, `build_e2e_pester_crowdsec-stack`.

Decisions are numbered in `design.md`. Run only the touched packages while working. No existing test changes, except the captcha call sites in 1.3.

## 1. Setting and seams

- [x] 1.1 `pkg/configuration`: add `BouncerRemediationHeadersLegStates` (design 6), and its entry in `docs/configuration.md` next to `bouncerRemediationHeadersCustomName`: what it adds, that it needs the header name, and that visitors see which protections exist and which are down. Widen the text of `bouncerRemediationHeadersCustomName`. Verify: `go test ./pkg/configuration ./tests/docs` passes; a test shows default false, and that the setting on without a header name validates.
- [x] 1.2 `pkg/appsec`: the passthrough field on `Response` (design 4). Verify with `pkg/appsec` tests: true for unreachable, 401, 500, and an unexpected status with `passthrough`; false for a 200, an oversized 200, and a 200 with no action; a listener body that names the field in JSON does not set it.
- [x] 1.3 `pkg/captcha`: `ServeHTTP` and `WriteSolvedRedirect` take the solved value; the constant moves to `pkg/bouncer` (design 5). Update the call sites in tests, nothing else in them. Verify: `go test ./pkg/captcha ./pkg/bouncer` passes, and the solved header is still `a=captcha,r=solved`.
- [x] 1.4 `pkg/lapi`: read accessor for "a stream load has finished". Verify with a `pkg/lapi` test: false on a new client, true after one successful poll, still true after a failed one.

## 2. Header writer and `ServeHTTP`

- [x] 2.1 `pkg/bouncer/remediation_header.go`: note a leg state, join, `a=pass`, and the new tokens (design 1, 2). Resolve the feature boolean in `New`. Verify with unit tests: member order, `o` and `b` before the leg members, a relayed action with no usable character gives `a=unknown,r=appsec` plus the states with the feature on and no value with it off, and zero allocations of the new functions with the feature off (`testing.AllocsPerRun`).
- [x] 2.2 `ServeHTTP`: delete the header at entry, the 502 value, trusted clients, `a=pass` before `next`. Verify with tests: trusted client with four legs and with one, 502, a value from an earlier middleware removed when on and kept when off, a disabled bouncer untouched.

## 3. Leg states

One test per scenario of "Leg values in the verdict header"; each names its scenario.

- [x] 3.1 LAPI (design 4). Verify: `ok` for a miss, a cached clean answer, and a remap to pass; `blocked` for ban, captcha, captcha let through by a cleared gate and by `bypassCaptcha`, and a decision returned with an error; `failure` for no client, lookup error, Redis read error, unhealthy stream, and a miss before the first load (the request still passes); `backoff`; `bypass`.
- [x] 3.2 Rate limit. Verify: `ok` under the limit, with no matching bucket, with a `log` bucket over its limit, and with a counter that answers locally; `blocked` for both bucket actions; `failure` for a counter error and for a missing owner; `backoff`; `bypass` for a rule, a widget asset, and a challenge-form POST; no key on a router without the rate limit.
- [x] 3.3 AppSec, with a captcha action rule too. Verify: `ok` for 200, oversized 200, and 200 with no action; `blocked` for ban, captcha, challenge, and an unknown action; `failure` for no client, unreachable, 401, 500, an unexpected status, and 403 with no action, each with `passthrough` and with `ban`; `backoff`; `bypass`; no key on each client-body error.
- [x] 3.4 ModSec. Verify: `ok`, `blocked` for 3xx and 4xx, `failure` for no client and a 5xx with `passthrough` and with `ban`, `backoff`, `bypass`, no key on client-body errors and on 413.
- [x] 3.5 The six examples. Verify: one table test on a router with the four legs, with the exact values of the scenarios "All healthy, allowed" to "LAPI bans".

## 4. No unfinished value

- [x] 4.1 Complete every exit in the table of design 3: 404, 413, the relay, the captcha values. Verify with one table test, one row per exit, feature on. A shared helper checks the headers **as sent** (`ResponseRecorder.Result().Header`, or what `next` sees): one value, starting with `a=`, no repeated key, and the exact text. Rows: 502; trusted; ban rule; ban by GET, by HEAD, with no template, and with status 204; captcha downgrade; challenge page; first solve; second-tab POST; widget asset; cleared gate; `bypassCaptcha`; rate-limit answer and challenge form; AppSec ban, empty challenge, relay by GET and HEAD, unknown action, action with no usable character; relay with the same name in `user_headers`, in canonical and lower case; each client-body error on both WAF legs; 404; 413; ModSec block, and block with the same name from the sidecar; captcha action rule unsolved and solved; two chained bouncers.
- [x] 4.2 The same rows with the setting off, and with the setting on without a header name. Verify: each response has the status, headers, and body it has on `origin/master`; write the expected header values out in the test, do not derive them.
- [x] 4.3 Cost. Verify: a Go benchmark of `ServeHTTP` with four in-process legs, setting off and on; report ns and allocations per request for both, and the off result against `origin/master`.

## 5. Documentation

Present tense, impersonal voice, no history. Verify the group with `go test ./tests/docs` and by reading each page against the specs.

- [x] 5.1 `docs/how-to/verdict-in-access-logs.md`: how to turn the leg states on; `a` and `r` are no longer both "Always" (`a=pass` has no `r`); the leg keys, the five values, and when a key is missing; the examples table; `a=pass` and the three `a=error` reasons; what a passed request gets with the setting off and on; that `failure` on a LAPI passthrough is told apart in the Traefik log; that `lapi=ok` with `lapiUpdateMaxFailure: -1` can come from an old list; that the buffered rate limit reports `ok` while it counts locally in a Redis outage; that `blocked` with `a=pass` is a captcha that was let through.
- [x] 5.2 The same page, limits:
  - the visitor receives the header, which shows which protections exist and which are down;
  - a `headers` middleware that removes it also removes it from the access log, and does not remove it from a 101 or 103 answer;
  - a backend that answers 103 Early Hints loses it on the final response and in the log;
  - a backend that sends the same name adds a second value, and a sidecar's block replaces it, so the name must be one nothing else sends;
  - of two chained routers with the same name, the inner one's value stays;
  - a cache or CDN may store it with a page, which then shows the states of the request that filled the cache (not tested).
- [x] 5.3 `docs/failure-modes.md`: the "The connection is not there" table and the paragraph after it, and the bullet "A `passthrough` carries no header", with the leg-state value of each leg, the rate limit without an owner included.
- [x] 5.4 `docs/modsecurity.md` (sidecar answer table and the outage paragraph), `docs/rate-limit.md` ("When the policy is not loaded"), `docs/how-to/captcha-off-api-routes.md` ("It gets no remediation header"), `docs/how-to/crowdsec-down.md` ("without that header"), `docs/middleware-architecture.md` (the per-router settings list).
- [x] 5.5 Devdocs: `core_plugin_middleware.md` (term "Remediation header" and the usage bullet on formatting), `core_plugin_middleware_action-rules.md`, `core_plugin_middleware_captcha-routing.md`, `core_plugin_middleware_captcha-widget.md`, `core_plugin_modsecurity_inspect.md`, `core_plugin_appsec.md`, `core_plugin_ratelimit.md`. Verify: `validate-artifact-names` is clean.
- [x] 5.6 `docs/how-to/verdict-in-access-logs.md`: how to keep the header in the access log and hide it from visitors with `traefik-swapheaders` as the outermost middleware, and its limits. Verify with the real plugin and this branch on Yaegi v1 and v2, in a scratch lab that is not committed: allowed, ban, `retry`, `buffering`, 103, 101, server-sent events, a `mirroring` service under load, and a client that sends the header itself. Document only what is measured.

`.traefik.yml` lists no sibling setting and `examples/modsecurity` leaves the setting off: no change there.

## 6. Verification on the real stack

- [x] 6.1 Add one route and middleware to `tests/e2e/real/config/dynamic/waf-backoff.yml` as `build_e2e_pester_crowdsec-stack` says, with connections of its own (LAPI in `none` mode with metrics reporting off, a bucket with a limit the test never reaches, exact sync), and one context in `waf_backoff.Tests.ps1`. Send the CRS payload while AppSec still reports `failure`, before the fifth failure trips the gate. `AfterAll` starts both containers. Verify: `Assert-PesterDomainPartition` passes, and the existing contexts of the file are unchanged.
- [x] 6.2 Run `waf_backoff.Tests.ps1` and `waf_dual.Tests.ps1` on **Yaegi v2**: a scratch copy of the stack with `experimental.defaultRuntimeVersion: v2` (and any port or subnet remap), never committed. Verify: Traefik logs `Loading plugin with Yaegi v2`, and both files pass; report the counts. The runs prove: all healthy; AppSec down with passthrough, failure then backoff; ModSec down the same way; a ModSec block with AppSec down.
  - Result: `waf_backoff.Tests.ps1` and `waf_dual.Tests.ps1`, 13/13 on Yaegi v2 and 13/13 on Yaegi v1, run on the implement head, before the edits of the code review.
- [x] 6.3 Verify the change folder: `openspec validate report-leg-states-in-verdict-header` passes and `gofmt`, `go vet` are clean on the touched packages.

## Workflow follow-up

- The full `go test ./...` and CI (Yaegi v1 e2e included) run once at the end of code review.
