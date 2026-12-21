## Motivation
Reported upstream as [maxlerebourg/crowdsec-bouncer-traefik-plugin#405](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/405), "Silent 403 on HTTP/2 requests with an empty body (restic repo creation)". Upstream closed it with [maxlerebourg/crowdsec-bouncer-traefik-plugin#434](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/434), merged on 2026-12-06. This PR supersedes fork PR [#204](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/204), which fixed the AppSec side only, on a base older than the per-leg split, `pkg/wafhop` and the ModSec leg.

Both WAF legs read the client body before they judge a request. `wafhop.IsBodyUnreadable` puts any HTTP/2 or HTTP/3 request that has a body but no `Content-Length` into an "unreadable" class, and nothing in that class is read:

- **AppSec** (`pkg/appsec/query.go`): for POST, PUT and PATCH, `bouncerAppsecFailureAction` decides. With the default `passthrough`, AppSec gets a bodyless GET and the body reaches origin uninspected. With `ban`, AppSec is never queried and the client gets 403. `restic init` against `rest-server` sends `POST <repo>/?create=true` over HTTP/2 with an empty body and no `Content-Length`, so it is silently banned.
- **ModSec** (`pkg/modsecurity/inspect.go`): same rule under `bouncerModsecFailureAction`, default `passthrough`, so the sidecar gets the headers only.
- **DELETE** without `Content-Length` goes headers-only on both legs whatever the failure action, while the same DELETE with the header has its body inspected.

`Content-Length` is optional in HTTP/2 and HTTP/3. With default settings, any client can skip body inspection on both WAFs by leaving the header out. One failure action covers both "the WAF gave no answer" and "the client sent no length", so an operator cannot let restic through without also failing open when the WAF is down. Nothing proved, either, that no default configuration reads a request body without bound.

The fork does not port #434 as merged:

- The client-controlled `Content-Type` picks the path. `application/grpc`, `application/grpc+*` and `application/connect+*` stay unreadable, so with `crowdsecAppsecUnreadableBodyBlock: false` a request that claims gRPC still skips inspection.
- There is no plugin deadline. A stalled body ends only at Traefik's `readTimeout`.
- HTTP/2 and HTTP/3 methods other than POST, PUT and PATCH without `Content-Length` stay headers-only.
- It changes the AppSec leg only. The fork has no `crowdsecAppsecUnreadableBodyBlock` (per-leg failure actions replace it) and also runs a ModSec leg with the same bypass.

Priority: P1 — production is unsafe today: with the default failure actions, any HTTP/2 or HTTP/3 client skips body inspection on AppSec and ModSec by leaving out `Content-Length`.

## Implementation
Bodies of unknown length are not a separate class: `IsBodyUnreadable`, `IsMethodWithBody`, AppSec's `errUnreadableBody` and both drop branches are deleted. Each leg reads every body it forwards through the one shared `wafhop.ReadBody`. AppSec reads POST, PUT, PATCH and DELETE, truncated at `appsecBodyLimit`. ModSec reads any method, with 413 over `modsecBodyLimit`. A body AppSec read whole is reused by ModSec with no second read and no second timer.

When `ContentLength < 0` (HTTP/1.1 chunked, HTTP/2, h2c, HTTP/3), `ReadBody` reads under a total per-leg deadline: `appsecBodyReadTimeoutSeconds` / `modsecBodyReadTimeoutSeconds`, default 30, minimum 1. Each key sits on its leg's Client and in that leg's reclaim identity, because leg instances are shared by owner. The deadline:

- A `time.AfterFunc` timer runs only while this call reads from the client.
- When it fires, it calls `SetReadDeadline(time.Now())` on a per-request `*http.ResponseController` the bouncer builds from `rw`. If there is no controller, or the call fails, it closes the body instead.
- `timedOut := !timer.Stop()` is checked before `IsClientGone`, because on HTTP/1.1 the cut also cancels the request context.
- The success path sets no deadline, so Traefik's `readTimeout` still bounds the rest of an oversize body.
- There is no goroutine, `select` or atomic type of the plugin's own, and the parameter is the concrete controller (an interface holding it panics under Yaegi v0.16.1, measured).

On expiry both legs return `wafhop.ErrBodyReadTimeout`. One bouncer handler answers HTTP 400 with `error:body-read-timeout`: no ban, no dropped metrics, no failure action, no gate record, `next` not called. It also writes a debounced (5 s per leg) WARN with `ip`, `method`, `host`, `path` (no query) and `timeoutSeconds`, naming the timeout key and the `bypassAppsec` / `bypassModsec` action. The answer is 400, like the other "client body did not arrive whole" cases, rather than a ban that would count a slow client as a WAF drop. Each failure action covers only a WAF that gave no verdict. `appsecBodyLimit <= 0` maps to 10 MiB through `configuration.EffectiveAppsecBodyLimit`, both in `Prepare` (so 0, negative values and 10485760 hash to one reclaim identity) and in `New`. `ReadBody` has no uncapped mode.

Proof:

- Unit tests in `wafhop`, `appsec`, `modsecurity`, `configuration` and `bouncer` cover the restic shape reaching origin on both legs, a 400 under every failure action, the HTTP/1.1 cut through a real `httptest` server on each leg, and the WARN debounce. A Yaegi v0.16.1 test runs the deadline path.
- A root-package test drives `CreateConfig` + `New` + `ServeHTTP` natively and under Yaegi with a lazily generated, byte-counting 2 GiB body. With `appsecBodyLimit` omitted, `0` or `-1`, each with `Content-Length`, HTTP/1.1 chunked and HTTP/2, at most 10485761 bytes are read before `next`. ModSec alone answers 413 after at most 8388609. Both legs read at most the larger limit plus one. Only an explicit larger limit reads a body whole.
- The mock AppSec e2e on Traefik v3.7.19 answers stalled HTTP/1.1 chunked and HTTP/2 bodies with 400 at the 2 s deadline (asserted between 1.5 and 3.5 s), before the client ends the body at 5 s. The real ModSec e2e over h2c lets the restic shape through, blocks an XSS body sent without a length, and answers a stalled body with 400 `error:body-read-timeout`.

## What this changes
**Operators.** Breaking: (1) `appsecBodyLimit` 0 or negative means the 10 MiB default, and there is no unlimited value; (2) request bodies without `Content-Length` are read and inspected on both WAFs under `appsecBodyReadTimeoutSeconds` / `modsecBodyReadTimeoutSeconds` (default 30), and a body that does not arrive in time gets HTTP 400 `error:body-read-timeout`, so routes that stream request bodies (gRPC client or bidirectional streaming, Connect streaming, slow uploads) need a `bouncerActionRules` `bypassAppsec` / `bypassModsec` (or `bypass`) rule or a higher timeout, see [Run streaming request bodies through the WAF legs](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/streaming-request-bodies.md); (3) failure actions no longer cover the client's own body: a body that cannot be read or does not arrive in time gets HTTP 400 (ModSec over its limit 413) whatever `bouncerAppsecFailureAction` / `bouncerModsecFailureAction` say. The HTTP/1.1 read cut at the deadline is measured on Traefik v3.7.19 (mock e2e); HTTP/3 is not measured.
**Admin users.** None.
**Developers.** `appsec.Client.Query` takes a `*http.ResponseController`, `modsecurity.Client.Inspect` takes one instead of `failureAction`, `wafhop.ReadBody` takes the controller and a timeout and requires `limit >= 1`, `wafhop.IsBodyUnreadable` / `IsMethodWithBody` are removed, and the new `wafhop.ErrBodyReadTimeout` (aliased as `appsec.ErrBodyReadTimeout`) must be handled apart from `ErrClientBodyRead`.
**End users.** A client that sends a body without `Content-Length`, such as `restic init` over HTTP/2, reaches the application after inspection instead of getting a silent 403 or skipping inspection, and a request body that does not end within the timeout gets HTTP 400.

## Merge readiness
Ready for review. 1 items remain.

Priority: P1 — production is unsafe today: with the default failure actions, any HTTP/2 or HTTP/3 client skips body inspection on AppSec and ModSec by leaving out `Content-Length`.
Reviewed head: acd6f9c4
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/237/checks |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-11-23-waf-unknown-length-body pushed | `git` |
| OpenSpec | waf-body-read-bound-by-default | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/237 | pr-host |
| CI | build acd6f9c4 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/237/checks | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/237/checks |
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
- [core_plugin_wafhop_shared-request](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/openspec/changes/archive/2026-12-21-waf-body-read-bound-by-default/proposal.md) — modified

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
Ticket 2026-11-23-waf-unknown-length-body on branch 2026-11-23-waf-unknown-length-body targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/237; CI build acd6f9c4 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/237/checks.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| How is the "never reads a body without bound by omission of configuration" test built, which cases does it cover, and what does it assert? | additive asked — one new test file, no production change; round 2 requirement 2 "NEW TEST REQUIRED: prove that, by omission of configuration, the plugin never reads a request body without bound. Through real `New()` + `ServeHTTP`, send a ~2 GB body generated lazily … assert the plugin consumes at most `limit + 1` bytes before handing off to next" | assumed — one root-package file (e.g. `zzz_servehttp_body_read_bound_test.go`). Config starts from `CreateConfig()` (what Traefik decodes YAML onto, so "omitted" = its default) with only the keys of each case set; LAPI off (`LapiEnabled=false`, `LapiKey=""`, as `cfgModsecOwnerAt` does) or the `liveLAPI` stub. AppSec and ModSec are one `httptest.Server` each (or shared) that drains the body (`io.Copy(io.Discard, r.Body)`) and answers 200; a stub that does not drain can fail the 10 MiB forward and turn the case into a failure-action pass, so AppSec's stub also records the bytes it received and the test asserts it got exactly the leg's limit. The body is a type with `Read` copying from a fixed 64 KiB chunk (builtin `copy`, no per-byte loop, so Yaegi stays fast), a running counter, a 2 GiB total, `Close` no-op; it never allocates the total. `next` stores the counter on entry and does not read the body. Cases (all measured, Concepts › Round 2: bound test probe): AppSec `appsecBodyLimit` omitted / `0` / `-1`, each with `ContentLength = 2 GiB` and with `ContentLength = -1` at `ProtoMajor` 1 (chunked) and 2; ModSec `modsecBodyLimit` omitted, with and without length → 413, `next` not called; both legs with defaults → 413, and both legs with `appsecBodyLimit: 1048576` (ModSec limit larger) → 413; control `appsecBodyLimit: 67108864` with a 32 MiB body → 200 and the whole body read. Asserts: counter at `next` (when called) and after `ServeHTTP` ≤ `limit + 1` (AppSec 10485761, ModSec 8388609), both legs ≤ `max(appsecLimit, modsecLimit) + 1`; status 200 / 413; `next` called or not; control counter = 32 MiB. Runtime measured natively: 0.12 s for 10 cases. `math.MaxInt64` is not a case (already unit-tested, `pkg/wafhop/zzz_body_test.go:186-200`). Yaegi: the root package runs under `yaegi test -v .` in CI, so the test runs there with no extra harness; close `httptest` servers through a closure (`zzz_modsec_plugin_test.go:23`), no `select`, no `sync/atomic` generic types; implement relies on this branch's CI for the Yaegi measurement (local `yaegi test` needs the CI GOPATH layout). Propose (round 2): the bound is a live promise, specified as ADDED "A request body is read to at most the largest WAF limit plus one byte" in `core_plugin_wafhop_shared-request` (change `openspec/changes/waf-body-read-bound-by-default/`, design D1–D8, tasks group 1); file name `zzz_servehttp_body_read_bound_test.go`; expected values come from `configuration.DefaultAppsecBodyLimit` / `DefaultModsecBodyLimit`; task 1.3 proves the test fails when the cap is removed. Implement (round 2): landed as `zzz_servehttp_body_read_bound_test.go` `TestServeHTTP_BodyReadBound`, 10 `t.Run` cases from D7, config from `CreateConfig()` with only each case's keys, separate draining AppSec and ModSec stubs, expected values from `configuration.DefaultAppsecBodyLimit` / `DefaultModsecBodyLimit`; native run 0.12 s for all 10 cases, every counter equal to the probe's. Mutation check (task 1.3): `io.LimitReader(src, limit+1)` in `pkg/wafhop/body.go` was widened to `io.LimitReader(src, 4*limit+1)` instead of removing the cap, so a broken bound shows without buffering 2 GiB in memory; 9 of 10 cases failed, for example `appsec-omitted-length: read 41943041 bytes before next, want at most 10485761` and `modsec-omitted-http2: read 33554433 bytes by the end of ServeHTTP, want at most 8388609` (the control case passes, its 32 MiB body is under any cap); reverted, `git diff -- pkg/` empty. Yaegi (task 1.4): the first CI run (head `9c734d65`) failed in "Run tests with Yaegi" with `panic: reflect.Set: value of type http.ResponseWriter is not assignable to type int64` in the `next` closure: Yaegi v0.16.1 mishandles a closure with unnamed parameters (`func(http.ResponseWriter, *http.Request)`) that captures a variable. Named `_` parameters fix it (comment in the test). Reproduced and fixed locally with the yaegi v0.16.1 interpreter in the CI GOPATH layout (`GOPATH=<tmp> yaegi test -v github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin`, utilities copied from `vendor/` as the CI step does): the bound test passes in 0.17 s and the whole root package in 38 s. CI on head `7ac4d236`: step "Run tests with Yaegi" green in 37 s for the whole root package (job 156450657948); all 8 checks green. | implement |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_standards.md) — 4 total, 0 pending, 2 completed, 2 skipped
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_nitpicks.md) — 6 total, 0 pending, 1 completed, 5 skipped
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_spec.md) — 2 total, 0 pending, 2 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_security.md) — 2 total, 0 pending, 0 completed, 2 skipped
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_performance.md) — 2 total, 0 pending, 0 completed, 2 skipped
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_dead.md) — 1 total, 0 pending, 0 completed, 1 skipped
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-11-23-waf-unknown-length-body/devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/codereview_coverage.md) — 1 total, 0 pending, 1 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 15 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | acd6f9c4e328b57a239d2846cccc01d4ad7ae76c | Card must match the branch you measured |

### Stored data model
None.
