## Motivation
Reported upstream as [maxlerebourg/crowdsec-bouncer-traefik-plugin#405](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/405): "Silent 403 on HTTP/2 requests with an empty body (restic repo creation)". This PR supersedes [#204](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/204). #204 fixed the AppSec side only. It was built on a base older than the per-leg split (#219, #221), the shared `pkg/wafhop` package and the ModSec leg (#190), and it now conflicts with `master`.

Both WAF legs read the client body before they judge a request. `wafhop.IsBodyUnreadable` puts any HTTP/2 or HTTP/3 request that has a body but no `Content-Length` (`ContentLength < 0`) into an "unreadable" class, and nothing in that class is ever read. For POST, PUT and PATCH, each leg then hands the request to its failure action, which is meant for "the WAF gave no answer":

- **AppSec** (`bouncerAppsecFailureAction`, default `ban` until [#236](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/236), `passthrough` since): with `ban`, the request gets a 403 and AppSec is never queried. `restic init` against `rest-server` sends `POST <repo>/?create=true` over HTTP/2 with an empty body and no `Content-Length`, so it is silently banned. With `passthrough`, now the default, AppSec gets the headers only and the body reaches origin uninspected.
- **ModSec** (`bouncerModsecFailureAction`, default `passthrough`): the sidecar gets the headers only. With default settings, any client that leaves out `Content-Length` on HTTP/2 or HTTP/3 gets its body past CRS uninspected.
- **DELETE**, and any other method outside POST/PUT/PATCH, without `Content-Length` goes headers-only on both legs whatever the failure action. The same DELETE with the header has its body inspected.

`Content-Length` is optional in HTTP/2 and HTTP/3, so the client decides whether its body gets inspected. Because one failure action covers both "the WAF failed" and "the client sent no length", an operator cannot let restic through without also failing open when the WAF is down. HTTP/1.1 chunked bodies, which also have no length, are read today with no plugin deadline at all.

If nothing changes, both WAFs' default setups have a body-inspection bypass that any client can trigger (ModSec's, and AppSec's since #236 made `passthrough` its default), AppSec with `ban` blocks legitimate HTTP/2 clients that send no length, and the only workaround for one of these problems opens the other.

Priority: P1 — production is unsafe today: with ModSec's default failure action, any HTTP/2 or HTTP/3 client can skip body inspection by leaving out `Content-Length`.

## Implementation
Bodies of unknown length are no longer a separate class. `IsBodyUnreadable`, `IsMethodWithBody`, AppSec's `errUnreadableBody` and both drop branches are gone. Each leg reads every body it forwards through the one shared `wafhop.ReadBody` (AppSec: POST, PUT, PATCH, DELETE, truncated at `appsecBodyLimit`; ModSec: any method, 413 over `modsecBodyLimit`). A body that AppSec already read in full is reused by ModSec, with no second read and no second timer.

When `ContentLength < 0`, on any protocol (HTTP/1.1 chunked, HTTP/2, h2c, HTTP/3), `ReadBody` reads under a total deadline set per leg: `appsecBodyReadTimeoutSeconds` / `modsecBodyReadTimeoutSeconds`, default 30, minimum 1. Each key lives on its leg's Client and in that leg's reclaim identity, because leg instances are shared by owner. The deadline works like this:

- A `time.AfterFunc` timer is armed only while this call actually reads from the client.
- When the timer fires, it calls `SetReadDeadline(time.Now())` on a per-request `*http.ResponseController` that the bouncer builds from `rw`. If there is no controller, or the call fails, it closes the body instead.
- After the read, `fired := !timer.Stop()` is checked before `IsClientGone`. On HTTP/1.1 the cut also cancels the request context, so checking for a disconnect first would wrongly treat the timeout as a client that left.
- The success path never sets a deadline, so Traefik's own `readTimeout` still bounds the rest of an oversize body.
- There is no goroutine, `select` or atomic type of the plugin's own, so the code runs under Yaegi.
- The parameter is the concrete controller, not an interface: under Yaegi v0.16.1, a nil check on an interpreted interface that holds the controller panics inside the timer goroutine (measured).

When the deadline fires, both legs return a new `wafhop.ErrBodyReadTimeout`. The bouncer answers it in one shared handler: HTTP 400, header `error:body-read-timeout`, no ban, no dropped metrics, no failure action, no gate record, and `next` is not called. It also writes a debounced (5 s) WARN per leg with `ip`, `method`, `host`, `path` (no query string) and `timeoutSeconds`, naming the leg's timeout key and its `bypassAppsec` / `bypassModsec` (or `bypass`) action. The answer is 400 rather than a ban because `master` already answers every "client body did not arrive whole" case (Traefik's `readTimeout` included) as 400 with no ban. The plugin's deadline is the same symptom on a shorter clock, and a ban would count a slow client as a WAF drop. 408 was rejected because clients retry it automatically. Each failure action now covers only a WAF that gave no verdict. `appsecBodyLimit <= 0` maps to 10 MiB through `configuration.EffectiveAppsecBodyLimit` (in `Prepare`, so the reclaim identity hashes 0, negative values and 10485760 the same, and in `New`). As a result, `ReadBody` no longer has a "no cap" mode.

Why not the alternatives (upstream PRs re-read on their current heads; both still open):

- **Upstream [#407](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/407):**
  - The wait is hardcoded (`time.Second`).
  - `appsecBodyLimit <= 0` still drops without reading.
  - `crowdsecAppsecUnreadableBodyBlock: false` and DELETE without `Content-Length` stay headers-only, so the client's signal still reduces inspection.
  - A read that times out runs in its own goroutine that nothing cancels. On Go's HTTP/2 server it ends when the stream closes; on an HTTP/1.1-shaped path it would hold the response. This plugin also avoids starting goroutines on the request path under Yaegi.
- **Upstream [#434](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/434):**
  - The client-controlled `Content-Type` picks the path (`application/grpc`, `application/grpc+*`, `application/connect+*`; a duplicated `Content-Type` counts as readable). With the flag set to `false`, a request that claims gRPC skips body inspection.
  - There is no plugin deadline: a stalled body fails only at Traefik's `readTimeout` (60 s by default).
  - gRPC unary calls are blocked by default.
  - HTTP/2/3 GET and DELETE without `Content-Length` stay headers-only.
- **Setting `crowdsecAppsecUnreadableBodyBlock: false`** (the workaround the #405 author verified): any client that leaves out `Content-Length` skips body inspection. That is the bypass this change removes.

Proof:

- Unit tests in `wafhop`, `appsec`, `modsecurity`, `configuration` and `bouncer` cover the restic shape reaching origin on both legs, a 400 under every failure action, and the WARN debounce.
- A Yaegi v0.16.1 test runs the deadline path.
- The mock AppSec e2e, on Traefik v3.7.19, measured a 400 at 2.0 s for stalled HTTP/1.1 chunked and HTTP/2 bodies with a 2 s timeout. #204 had recorded that an HTTP/1.1 read could not be cut on v3.7.11; that limitation does not reproduce here.
- The real ModSec e2e over h2c lets the restic shape through, blocks an XSS body sent without a length, and answers a stalled body with 400 `error:body-read-timeout`.
- HTTP/3 was not measured; the docs say "expected".

## What this changes
**Operators.** Breaking: `appsecBodyLimit` 0 or negative now means 10 MiB (0 used to mean no cap, negative was a validation error); bodies without `Content-Length` (HTTP/1.1 chunked, HTTP/2, HTTP/3) are now read, capped and inspected on both legs, so ModSec inspects bodies it used to pass headers-only; each leg's new `appsecBodyReadTimeoutSeconds` / `modsecBodyReadTimeoutSeconds` (default 30, minimum 1) answers a body that does not arrive in time with HTTP 400 `error:body-read-timeout` and a WARN, whatever the failure action says, so routes that stream request bodies (gRPC client/bidi, Connect streaming, slow uploads) need a `bouncerActionRules` `bypassAppsec` / `bypassModsec` (or `bypass`) rule or a higher timeout; and the failure actions no longer cover the client's body.
**Admin users.** None.
**Developers.** `appsec.Client.Query` gains a `*http.ResponseController` parameter, `modsecurity.Client.Inspect` takes one instead of `failureAction`, `wafhop.ReadBody` takes the controller and a timeout and requires `limit >= 1`, `wafhop.IsBodyUnreadable` / `IsMethodWithBody` are removed, and the new `ErrBodyReadTimeout` (in `wafhop`, aliased in `appsec`) must be handled apart from `ErrClientBodyRead`.
**End users.** A client that sends a body without `Content-Length`, such as `restic init` over HTTP/2, now reaches the application after inspection instead of getting a silent 403 (AppSec `ban`) or skipping inspection (`passthrough`), and a request body that never ends within the timeout gets HTTP 400.

## Merge readiness
Ready for review. 1 items remain.

Priority: P1 — production is unsafe today: with ModSec's default failure action, any HTTP/2 or HTTP/3 client can skip body inspection by leaving out `Content-Length`.
Reviewed head: 31d075f5
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50701335509 |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-11-23-waf-unknown-length-body pushed | `git` |
| OpenSpec | waf-body-read-bound-by-default | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/237 | pr-host |
| CI | build 50701335509 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50701335509 | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50701335509 |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_appsec_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/changes/archive/2026-11-23-waf-inspect-unknown-length-body/proposal.md) — modified
- [core_plugin_appsec_failure-action](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/changes/archive/2026-11-23-waf-inspect-unknown-length-body/proposal.md) — modified
- [core_plugin_middleware_bouncer](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/changes/archive/2026-11-23-waf-inspect-unknown-length-body/proposal.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/changes/archive/2026-11-23-waf-inspect-unknown-length-body/proposal.md) — modified
- [core_plugin_modsecurity_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/changes/archive/2026-11-23-waf-inspect-unknown-length-body/proposal.md) — modified
- [core_plugin_modsecurity_inspect](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/changes/archive/2026-11-23-waf-inspect-unknown-length-body/proposal.md) — modified
- [core_plugin_wafhop_shared-request](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/changes/archive/2026-11-23-waf-inspect-unknown-length-body/proposal.md) — modified
- [core_plugin_wafhop_shared-request](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/changes/waf-body-read-bound-by-default/proposal.md) — modified

Completed:
- [core_plugin_appsec_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/specs/core_plugin_appsec_client/spec.md) — modified
- [core_plugin_appsec_failure-action](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/specs/core_plugin_appsec_failure-action/spec.md) — modified
- [core_plugin_middleware_bouncer](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/specs/core_plugin_middleware_bouncer/spec.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/specs/core_plugin_middleware_config-validation/spec.md) — modified
- [core_plugin_modsecurity_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/specs/core_plugin_modsecurity_client/spec.md) — modified
- [core_plugin_modsecurity_inspect](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/specs/core_plugin_modsecurity_inspect/spec.md) — modified
- [core_plugin_wafhop_shared-request](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/specs/core_plugin_wafhop_shared-request/spec.md) — modified


## Deviations from the ask
- taken: a total read deadline on bodies of unknown length, implemented once in `pkg/wafhop` for both legs, that blocks independently of the failure action (decisions 1 and 2); no criterion names a signature change. → the shipped signatures are `wafhop.ReadBody(httpReq, limit, mode, ctrl *http.ResponseController, timeout)`, `appsec.Client.Query(req, pol, ctrl)` (new third parameter) and `modsecurity.Client.Inspect(req, ctrl)` (replaces its `failureAction` parameter, used only by the removed drop branch). The bouncer builds `ctrl` from `rw` with `http.NewResponseController`. Call sites migrated: `Query` 1 production + 69 test, `Inspect` 1 production + 5 test (explore.md, Call sites). Change of mind: explore first chose a narrow interface `wafhop.ReadDeadliner` so tests could pass a stub; implement replaced it with the concrete controller after measuring that the interface panics under Yaegi v0.16.1 (third row). Tests pass `nil` (the `Body.Close` fallback), a recorder's controller, or a real `httptest` server's. — `pkg/bouncer (sole owner of rw); pkg/wafhop/body.go (ReadBody, owner of the read and the deadline)` — the response writer is the only handle that sets a read deadline on HTTP/1.1 (`Body.Close` cannot cut it, #204 measurement); the bouncer owns it and the shared read owns the cut. Rank `bounded incidental` (explore.md, open question on how the control reaches `pkg/wafhop`); the concrete type is the one Yaegi runs. Requester: not asked.


## Follow-up issues
- [ ] [AppSec call is not canceled when the client leaves](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/knowledge/debt/2026-11-23-appsec-call-ignores-inbound-cancel.md) — the AppSec listener request does not carry the inbound context, so a client that leaves keeps the call open until `appsecHttpTimeoutSeconds` (pre-existing; found by the 180 s `Test_appsecQuery_hopCancelDoesNotTripGate`).


## How this fits together
Ticket 2026-11-23-waf-unknown-length-body on branch 2026-11-23-waf-unknown-length-body targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/237; CI build 50701335509 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50701335509.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| How is the "never reads a body without bound by omission of configuration" test built, which cases does it cover, and what does it assert? | additive asked — one new test file, no production change; round 2 requirement 2 "NEW TEST REQUIRED: prove that, by omission of configuration, the plugin never reads a request body without bound. Through real `New()` + `ServeHTTP`, send a ~2 GB body generated lazily … assert the plugin consumes at most `limit + 1` bytes before handing off to next" | assumed — one root-package file (e.g. `zzz_servehttp_body_read_bound_test.go`). Config starts from `CreateConfig()` (what Traefik decodes YAML onto, so "omitted" = its default) with only the keys of each case set; LAPI off (`LapiEnabled=false`, `LapiKey=""`, as `cfgModsecOwnerAt` does) or the `liveLAPI` stub. AppSec and ModSec are one `httptest.Server` each (or shared) that drains the body (`io.Copy(io.Discard, r.Body)`) and answers 200; a stub that does not drain can fail the 10 MiB forward and turn the case into a failure-action pass, so AppSec's stub also records the bytes it received and the test asserts it got exactly the leg's limit. The body is a type with `Read` copying from a fixed 64 KiB chunk (builtin `copy`, no per-byte loop, so Yaegi stays fast), a running counter, a 2 GiB total, `Close` no-op; it never allocates the total. `next` stores the counter on entry and does not read the body. Cases (all measured, Concepts › Round 2: bound test probe): AppSec `appsecBodyLimit` omitted / `0` / `-1`, each with `ContentLength = 2 GiB` and with `ContentLength = -1` at `ProtoMajor` 1 (chunked) and 2; ModSec `modsecBodyLimit` omitted, with and without length → 413, `next` not called; both legs with defaults → 413, and both legs with `appsecBodyLimit: 1048576` (ModSec limit larger) → 413; control `appsecBodyLimit: 67108864` with a 32 MiB body → 200 and the whole body read. Asserts: counter at `next` (when called) and after `ServeHTTP` ≤ `limit + 1` (AppSec 10485761, ModSec 8388609), both legs ≤ `max(appsecLimit, modsecLimit) + 1`; status 200 / 413; `next` called or not; control counter = 32 MiB. Runtime measured natively: 0.12 s for 10 cases. `math.MaxInt64` is not a case (already unit-tested, `pkg/wafhop/zzz_body_test.go:186-200`). Yaegi: the root package runs under `yaegi test -v .` in CI, so the test runs there with no extra harness; close `httptest` servers through a closure (`zzz_modsec_plugin_test.go:23`), no `select`, no `sync/atomic` generic types; implement relies on this branch's CI for the Yaegi measurement (local `yaegi test` needs the CI GOPATH layout). Propose (round 2): the bound is a live promise, specified as ADDED "A request body is read to at most the largest WAF limit plus one byte" in `core_plugin_wafhop_shared-request` (change `openspec/changes/waf-body-read-bound-by-default/`, design D1–D8, tasks group 1); file name `zzz_servehttp_body_read_bound_test.go`; expected values come from `configuration.DefaultAppsecBodyLimit` / `DefaultModsecBodyLimit`; task 1.3 proves the test fails when the cap is removed. Implement (round 2): landed as `zzz_servehttp_body_read_bound_test.go` `TestServeHTTP_BodyReadBound`, 10 `t.Run` cases from D7, config from `CreateConfig()` with only each case's keys, separate draining AppSec and ModSec stubs, expected values from `configuration.DefaultAppsecBodyLimit` / `DefaultModsecBodyLimit`; native run 0.12 s for all 10 cases, every counter equal to the probe's. Mutation check (task 1.3): `io.LimitReader(src, limit+1)` in `pkg/wafhop/body.go` was widened to `io.LimitReader(src, 4*limit+1)` instead of removing the cap, so a broken bound shows without buffering 2 GiB in memory; 9 of 10 cases failed, for example `appsec-omitted-length: read 41943041 bytes before next, want at most 10485761` and `modsec-omitted-http2: read 33554433 bytes by the end of ServeHTTP, want at most 8388609` (the control case passes, its 32 MiB body is under any cap); reverted, `git diff -- pkg/` empty. Yaegi (task 1.4): the first CI run (head `9c734d65`) failed in "Run tests with Yaegi" with `panic: reflect.Set: value of type http.ResponseWriter is not assignable to type int64` in the `next` closure: Yaegi v0.16.1 mishandles a closure with unnamed parameters (`func(http.ResponseWriter, *http.Request)`) that captures a variable. Named `_` parameters fix it (comment in the test). Reproduced and fixed locally with the yaegi v0.16.1 interpreter in the CI GOPATH layout (`GOPATH=<tmp> yaegi test -v github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin`, utilities copied from `vendor/` as the CI step does): the bound test passes in 0.17 s and the whole root package in 38 s. CI on head `7ac4d236`: step "Run tests with Yaegi" green in 37 s for the whole root package (job 156450657948); all 8 checks green. | implement |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_standards.md) — 3 total, 0 pending, 1 completed, 2 skipped
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_nitpicks.md) — 7 total, 0 pending, 2 completed, 5 skipped
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_spec.md) — 2 total, 0 pending, 0 completed, 2 skipped
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_security.md) — 3 total, 0 pending, 1 completed, 2 skipped
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_performance.md) — 2 total, 0 pending, 0 completed, 2 skipped
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_dead.md) — 2 total, 0 pending, 1 completed, 1 skipped
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_coverage.md) — 1 total, 0 pending, 1 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 15 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 31d075f523e5c8c905c66bb92f1d875966d8d18a | Card must match the branch you measured |

### Stored data model
None.
