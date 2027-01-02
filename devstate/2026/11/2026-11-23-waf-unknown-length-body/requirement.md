# Requirement
IssueKey: 2026-11-23-waf-unknown-length-body

Round 2. The round-1 caller spec (`ticket/source.md`, 2026-11-23) is copied in full first: it is the design PR #237 delivered and the owner approved landing. The round-2 caller spec (`ticket/source-round2.md`, owner-approved 2026-12-20) is copied in full after it and adds requirements; where the two disagree, round 2 wins (see `## Tensions`). The grounded sections after both were refreshed by prepare against `origin/master` @ `6f0dd488` (after the merge of PR #249) and against this branch after its merge of that commit (`46bb16c1`).

Upstream references (keep on the card and the PR):
- Upstream issue: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/405
- Upstream PR: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/434
- Fork PR being landed: https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/237 (supersedes fork PR #204)

---

## Round 1 caller spec (ticket/source.md)

### WAF legs (AppSec and ModSec): inspect request bodies of unknown length instead of dropping them

Supersedes PR #204 (https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/204, branch `2026-11-14-appsec-unknown-length-body`), which fixed this for AppSec only on a base that predates the leg split (#219, #221), the shared `pkg/wafhop` package, and the ModSec leg (#190). #204 is now in conflict with `master` in 19 files. This ticket redoes the fix on current `master` and covers **both** WAF legs.

Upstream issue: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/405
("Silent 403 on HTTP/2 requests with an empty body (restic repo creation) — crowdsecAppsecUnreadableBodyBlock defaults to true").
Upstream candidate fixes, both OPEN and not merged:
- https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/407
- https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/434

The delivery card and the PR MUST reference upstream issue #405 by URL and say that this PR supersedes #204.

#### Reference material (reuse, do not copy blindly)

PR #204's run bus is on `origin/2026-11-14-appsec-unknown-length-body` under `devstate/2026/11/2026-11-14-appsec-unknown-length-body/` (`explore.md`, `requirement.md`, `deviations.md`, `card.md`) and its code/specs/README/tests are on that branch. Its explore decisions (key name `appsecBodyReadTimeoutSeconds`, default 30, min 1; timer + `http.ResponseController.SetReadDeadline` with `Body.Close` fallback and no goroutine/select/atomic for Yaegi; timer flag `!timer.Stop()` classifies the deadline before the client-gone check; ban path with header `ban:appsec-body-timeout` and metrics origin `plugin:appsec_body_timeout`; debounced WARN naming `bypassAppsec`; `EffectiveAppsecBodyLimit`; why not upstream #407/#434) are the starting point. Re-measure them against current `master`: the code they cite has moved (`pkg/wafhop/body.go`, `pkg/appsec/query.go`, `pkg/modsecurity/inspect.go`, `pkg/bouncer/*` split per leg), master now has `wafhop.ErrClientBodyRead` (answered 400 without a ban), and Traefik in e2e moved from v3.7.11 to v3.7.19 (re-measure the HTTP/1.1 deadline-cut limitation #204 recorded).

#### Problem (on master)

1. `pkg/wafhop/body.go` `IsBodyUnreadable` classifies any HTTP/2 or HTTP/3 request with a body and `ContentLength < 0` (no `Content-Length` header) as unreadable without trying to read it.
   - AppSec (`pkg/appsec/query.go` `newAppsecBodyRequest`): POST/PUT/PATCH → `errUnreadableBody` → `bouncerAppsecFailureAction` (default `ban` → 403, AppSec never queried). With `passthrough`, headers-only to AppSec and the body reaches origin uninspected.
   - ModSec (`pkg/modsecurity/inspect.go` `Inspect`): same rule with `bouncerModsecFailureAction`, whose default is `passthrough` — so on ModSec the bypass is the **default**: any client that omits `Content-Length` on HTTP/2/3 gets its body past ModSec uninspected.
   - Real-world victim: `restic init` against `rest-server` sends `POST <repo>/?create=true` over HTTP/2 with an empty body and no `Content-Length` → silent 403 with AppSec defaults.
2. The classification depends only on a client-controlled signal (`Content-Length` is optional in HTTP/2/3). A client-controlled signal reduces inspection.
3. DELETE without `Content-Length` (HTTP/2/3) goes headers-only on both legs regardless of the failure action, while a DELETE with the header has its body inspected.
4. One failure action covers both "the WAF failed" and "the client sent no length", so an operator cannot let restic through without also failing open on WAF outages.

#### Decisions (made by the human; carried over from #204, extended to ModSec; do not re-litigate)

1. Bodies of unknown length are read and inspected like any other body on **both** WAF legs, capped at the leg's body limit, with a **total read deadline** (time to receive the body, not an idle timeout), configurable through public config (not hardcoded). Implement the read and deadline **once in `pkg/wafhop`** so both legs share it; a body already buffered by the first leg is reused by the second (existing `bufferedBody` reuse). Whether there is one key per leg (`appsecBodyReadTimeoutSeconds` / `modsecBodyReadTimeoutSeconds`, consistent with per-leg settings and shared leg instances) or one shared key: explore decides and records why.
2. When the deadline expires the request is blocked, **independently of the leg's failure action** (fail-closed; otherwise `passthrough` + a slowly dripped body is a bypass again). Status/remediation: explore decides and records why, considering #204's ban path and master's newer `wafhop.ErrClientBodyRead` → 400 contract.
3. gRPC and Connect get **no special case** (no Content-Type classification). Unary calls end and are inspected; client/bidirectional streams hit the deadline and are blocked. Operators exclude genuine streaming routes with `bouncerActionRules` + `bypassAppsec` (and the ModSec equivalent, if one exists on master; if none exists, explore reports it).
4. `appsecBodyLimit` values `<= 0` become 10 MiB (10485760). This removes "0 = unlimited" and replaces today's validation error for negative values. `modsecBodyLimit` keeps its current validation (`>= 1`) and its `RejectOverLimit` (413) semantics.
5. Bodies larger than the AppSec limit: unchanged (first N bytes inspected, remainder forwarded uninspected). ModSec over-limit: unchanged (413).
6. Consequence of 1: a DELETE body without `Content-Length` is inspected like one with it, on both legs.
7. Each leg's failure action goes back to meaning only "the WAF failed" (unreachable, 5xx, unexpected status, response read error). Do NOT reintroduce `crowdsecAppsecUnreadableBodyBlock` or any bool that lets an unreadable body pass. Remove `IsBodyUnreadable` / `IsMethodWithBody` and their drop paths.
8. The deadline block is logged above Debug (Warn), debounced, with a message that tells the operator to exclude streaming routes with `bypassAppsec`.
9. Out of this ticket: the per-leg BackOffAction / default changes being worked in `2026-11-23-backoff-action-per-leg` (do not change any FailureAction default or gate behaviour here).

Principle: a client-controlled signal may only lead to more inspection or to a block, never to less inspection.

#### Deliverables

- Code + tests: unit (wafhop, appsec, modsecurity, bouncer), a Yaegi run of the deadline path, and the e2e scenarios that assert today's drop (mock AppSec `tests/e2e/mock/scenarios/appsec/run.sh`; real e2e for ModSec if it has an HTTP/2-without-length case). Add e2e coverage for restic-shape requests (HTTP/2, no `Content-Length`) through ModSec.
- OpenSpec change updating the failure-action specs of both legs, the body forwarding/limit specs, and the wafhop spec if one exists.
- Docs (README was split into `docs/` by #225 — put each item where that tree says): the new deadline key(s); `appsecBodyLimit <= 0` now means 10 MiB; a section on configuring applications with streaming request bodies (gRPC client/bidi streaming, Connect streaming, long uploads) via `bouncerActionRules` `bypassAppsec`, YAML examples, and the trade-off; that stripping `Content-Length` no longer skips inspection on either leg; failure-modes tables updated.
- PR in **English** to `master`. Title MUST start with `[NOMERGE] ` (the owner wants to review before merging), followed by the usual gitmoji title. The description MUST explain why not upstream #407 / #434 / the "set `crowdsecAppsecUnreadableBodyBlock: false`" fallback (re-use #204's verified analysis), and that it supersedes #204.

#### Out of scope

- Partial inspection of bodies over the AppSec limit (decision 5).
- GET/HEAD body forwarding policy.
- FailureAction / BackOffAction defaults and gate behaviour (decision 9).
- Closing PR #204 (the owner decides after review).

---

## Round 2 caller spec (ticket/source-round2.md)

### Rebase and land PR #237: inspect request bodies of unknown length on AppSec and ModSec

#### Upstream origin
- Upstream PR: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/434 (commit 66efcb3c, "buffer non-streaming HTTP/2+ request bodies without Content-Length")
- Upstream issue: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/405
- Fork PR being landed: https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/237 (branch `2026-11-23-waf-unknown-length-body`, head dd7a7913, base 302a9183 from 2026-11-23, title starts with [NOMERGE]); supersedes fork #204.
- The delivery card MUST cite the upstream PR and issue in its Motivation.

#### Problem (verified 2026-12-20 on origin/master 8ea3178b)
`wafhop.IsBodyUnreadable` (`pkg/wafhop/body.go`) classes any HTTP/2 or HTTP/3 body without Content-Length as unreadable and never reads it. With the default `passthrough` failure action on both legs, AppSec gets a bodyless GET (`pkg/appsec/query.go` newAppsecBodyRequest) and ModSec gets no body (`pkg/modsecurity/inspect.go`): any client bypasses body inspection by omitting Content-Length. With `ban`, legitimate clients (restic init) get 403.

#### Owner decision (2026-12-20)
Land the design of PR #237 (read its card/body for the full design): every body is read through `wafhop.ReadBody`; bodies of unknown length are read under a total per-leg deadline (`time.AfterFunc` + `http.ResponseController.SetReadDeadline`, no plugin goroutine), and a timeout answers HTTP 400 `error:body-read-timeout` with no ban and no failure action. `appsecBodyLimit <= 0` maps to 10 MiB.

The branch is ~4 weeks behind master (many merges since: #236 backoff, #238, #231, #239, #243, #244, #248, #228 rate limit, #190 ModSec...). Bring the change onto current master (rebase, or re-apply on a fresh branch if the rebase is unmanageable), resolve conflicts, keep its tests, docs, devdocs and specs coherent with current master.

Additional owner requirements:
1. README: add a bullet (in the "what this fork adds"/feature list) stating that bodies without Content-Length are inspected under a per-WAF read timeout, and that routes that stream request bodies (gRPC client/bidi streaming, slow uploads) need a `bypassAppsec` / `bypassModsec` rule (scopable with `host`/`path` plus a `headers: Content-Type` condition) or a higher timeout, linking `docs/how-to/streaming-request-bodies.md`.
2. NEW TEST REQUIRED: prove that, by omission of configuration, the plugin never reads a request body without bound. Through real `New()` + `ServeHTTP`, send a ~2 GB body generated lazily (no allocation of 2 GB; a reader that counts bytes consumed) and assert the plugin consumes at most `limit + 1` bytes before handing off to next. Cases: `appsecBodyLimit` omitted, `0`, `-1`; with Content-Length and without (chunked / h2); ModSec with `modsecBodyLimit` omitted (8 MiB, 413); AppSec and ModSec on the same router. Control case: an explicit limit larger than the body reads it whole. A full read of a huge body must only happen when the operator explicitly sets a huge limit.
3. Key names: a later ticket (G) will convert all timeouts to duration strings. For THIS ticket keep the PR's names (`appsecBodyReadTimeoutSeconds` / `modsecBodyReadTimeoutSeconds`) unless trivially convertible; G will rename them.
4. Release notes (in the PR body) must list the breaking changes: `appsecBodyLimit` 0/negative = 10 MiB; streaming routes need bypass or a higher timeout; failure actions no longer cover the client's body.

#### Known interaction
Ticket E (EnableFullDuplex for bodies over the AppSec limit) must ship in the same release; do not implement it here.

#### Out of scope
Full-duplex fix (E), timeouts as durations (G), other review items.

---

## Current (code)

Two trees are cited. `master:` lines are `origin/master` @ `6f0dd488` (the problem as it ships). `branch:` lines are this branch @ `46bb16c1` (round-1 delivery of PR #237 merged with that master; build, vet and `go test ./...` pass).

Problem (round 1 problem 1–4, round 2 § Problem):
- master: unknown-length classifier `pkg/wafhop/body.go:46` `IsBodyUnreadable`; drop method set `pkg/wafhop/body.go:52` `IsMethodWithBody`.
- master: AppSec drop `pkg/appsec/query.go:263-269` (`newAppsecBodyRequest`: `errUnreadableBody` unless effective failure action is `passthrough`, else a bodyless GET); dispatch `pkg/appsec/query.go:119-126` (`Query`).
- master: ModSec drop `pkg/modsecurity/inspect.go:43-54` (`Inspect`: `ErrUnavailable` "streamed %s body without a length" unless `passthrough`, else headers only).
- master: both failure-action defaults are `passthrough`: `pkg/configuration/configuration.go:292` `EffectiveAppsecFailureAction`, `:310` `EffectiveModsecFailureAction`. With defaults, both legs skip body inspection for an HTTP/2/3 body without `Content-Length` (the round-2 bypass statement). The round-1 text "AppSec default `ban` → 403" describes an older master.
- branch: `IsBodyUnreadable`, `IsMethodWithBody`, `errUnreadableBody`: not found (removed).

Round 1 decision 1 / round 2 owner decision (shared read under a per-leg total deadline):
- master: `pkg/wafhop/body.go:87` `ReadBody(httpReq, limit, mode)`, no deadline; `limit <= 0` means no cap (`:80-81`, `:96`, `:127`).
- branch: `pkg/wafhop/body.go:81` `ReadBody(httpReq, limit, mode, ctrl *http.ResponseController, timeout)`; deadline only when `ContentLength < 0` via `time.AfterFunc` + cut through `ctrl`, `timedOut = !timer.Stop()` decided before the disconnect check; reads at most `limit+1` bytes through `io.LimitReader` except at `math.MaxInt64` (whole body); reuse of a whole body an earlier leg buffered (`bufferBody`, `*bufferedBody` `complete && !touched`).
- branch: callers `pkg/appsec/query.go:263`, `pkg/modsecurity/inspect.go:47`; the controller comes from `pkg/bouncer/bouncer_serve_appsec.go:66` and `pkg/bouncer/bouncer_serve_modsec.go:32` (`http.NewResponseController(rw)`).
- branch: keys `appsecBodyReadTimeoutSeconds` / `modsecBodyReadTimeoutSeconds` at `pkg/configuration/configuration.go:92`, `:189`; default `DefaultBodyReadTimeoutSeconds = 30` `:70`, set in `CreateConfig` `:355`, `:427`. master: not found.

Round 1 decision 2 / round 2 owner decision (timeout answers 400 `error:body-read-timeout`, no ban, no failure action):
- master: `wafhop.ErrClientBodyRead` → 400 `error:client-body-read` (`pkg/wafhop/body.go:24`, `pkg/bouncer/bouncer_serve_appsec.go:97`, `pkg/bouncer/bouncer_serve_modsec.go:51`, `pkg/bouncer/remediation_header.go:36`). Timeout path: not found.
- branch: `pkg/wafhop/body.go:31` `ErrBodyReadTimeout`; `pkg/appsec/query.go:66` alias; dispatch `pkg/bouncer/bouncer_serve_appsec.go:98`, `pkg/bouncer/bouncer_serve_modsec.go:44`; header reason `pkg/bouncer/remediation_header.go:37` `body-read-timeout`.

Round 1 decision 3 (streaming exclusions):
- master: `bypassAppsec` `pkg/httprule/action.go:17`, `bypassModsec` `pkg/httprule/action.go:20` (`SkipModsec` `:206`). gRPC / Connect classification: not found.
- branch: how-to `docs/how-to/streaming-request-bodies.md`, indexed at `docs/how-to/README.md:20`.

Round 1 decision 4 (`appsecBodyLimit <= 0` = 10 MiB):
- master: default `pkg/configuration/configuration.go:338` (10485760); `< 0` rejected `:1043-1044`; `0` = no cap (`pkg/wafhop/body.go:80-81`, comment in `pkg/appsec/query.go:271`); docs `docs/configuration.md:649`, `docs/concepts.md:84` ("`0` means no limit").
- branch: `DefaultAppsecBodyLimit` `pkg/configuration/configuration.go:67`; `EffectiveAppsecBodyLimit` `:281`; the `< 0` validation error is not found (so `-1` is accepted and maps to 10 MiB); `modsecBodyLimit` `>= 1` unchanged.

Round 2 requirement 1 (README bullet):
- branch and master: `README.md:12-35` ("What changed" list). A bullet on bodies without `Content-Length` / per-WAF read timeout / `bypassAppsec`/`bypassModsec` / link to `docs/how-to/streaming-request-bodies.md`: not found.

Round 2 requirement 2 ("never unbounded read by omission" test through real `New()` + `ServeHTTP`):
- Entry points: `plugin.go:216` `New`; root-package ServeHTTP tests already exist (`zzz_servehttp_appsec_body_read_test.go`, `zzz_modsec_plugin_test.go`, `zzz_traefikemulator_test.go`).
- A ~2 GB lazily generated, byte-counting body test with the listed cases (`appsecBodyLimit` omitted / `0` / `-1`; with and without `Content-Length`; ModSec omitted limit → 413; both legs on one router; explicit larger limit control): not found (no `zzz_*.go` matches a 2 GB / counting-reader test).

Round 2 requirement 3 (key names):
- branch: `appsecBodyReadTimeoutSeconds` / `modsecBodyReadTimeoutSeconds` (above). Sibling seconds keys stay integers: `pkg/configuration/configuration.go` `AppsecHTTPTimeoutSeconds`, `ModsecHTTPTimeoutSeconds`.

Round 2 requirement 4 (release notes in PR body):
- PR #237 body: round-1 card (deliver-card output), no "Breaking changes" release-notes block for `appsecBodyLimit` 0/negative, streaming routes, failure actions vs client body: not found in `devstate/staging/2026/11/2026-11-23-waf-unknown-length-body/card.md`.

Docs, specs, tests (round 1 deliverables, on branch):
- Docs: `docs/configuration.md:655-661` (`appsecBodyReadTimeoutSeconds`), `:719` (`modsecBodyReadTimeoutSeconds`), `:368`, `:434` (failure actions exclude the client body); `docs/failure-modes.md:172-174`; `docs/how-it-works.md:123`.
- Specs: change archived at `openspec/changes/archive/2026-11-23-waf-inspect-unknown-length-body/`; live specs carry it (e.g. `openspec/specs/core_plugin_appsec_client/spec.md` "Non-positive body limit is the default cap", "Expired body read deadline is not a disconnect").
- Unit/Yaegi: `pkg/wafhop/zzz_body_read_deadline_test.go`, `pkg/wafhop/zzz_yaegi_body_read_deadline_test.go`, `pkg/appsec/zzz_unknown_length_body_test.go`, `pkg/appsec/zzz_client_body_read_protocols_test.go`, `pkg/bouncer/zzz_body_read_timeout_test.go`, `pkg/configuration/zzz_waf_body_test.go`, `zzz_servehttp_appsec_body_read_test.go`.
- E2E: mock `tests/e2e/mock/scenarios/appsec/run.sh:68-74` (HTTP/2 POST without `Content-Length` inspected and allowed); real ModSec `tests/e2e/real/modsec.Tests.ps1` (HTTP/2 case present on branch). master: `tests/e2e/mock/scenarios/appsec/run.sh:48-52` asserts 403 for that shape.
- Traefik in e2e: `tests/e2e/real/config/docker-compose.test.yml:5` `traefik:v3.7.19`; CrowdSec `:646` `crowdsecurity/crowdsec:v1.8.3` (master #249).

## Out of scope

From the tickets:
- Full-duplex fix for bodies over the AppSec limit (ticket E, `EnableFullDuplex`): ships in the same release, not here.
- Converting timeouts to duration strings (ticket G); the two new keys stay `...Seconds`.
- Partial inspection of bodies over the AppSec limit; GET/HEAD body forwarding policy.
- FailureAction / BackOffAction defaults and gate behaviour.
- Closing fork PR #204.
- Other upstream-review items.

Inferred extras, listed and not taken:
- A plugin deadline on bodies with a declared `Content-Length` (slow uploads).
- Any change upstream (`maxlerebourg/...`) or a comment on issue #405 / PR #434.
- Rewording master text outside this ticket's rows (e.g. `docs/configuration.md:368` "Set `ban` to keep the earlier default.").

## Unknowns

Explore owns these.
- Whether the round-1 design still holds on current master after the merge: master since 2026-11-23 added per-leg BackOffAction (#236), `bouncerLapiRedisFailureAction` (#231), stdout-only logging (#238), origin-form AppSec URI (#249), rate limiting (#228). Tests pass after the merge; behavioural interactions (e.g. the timeout 400 vs the backoff gate, rate-limit ordering) not re-measured.
- How to make a ~2 GB body through `New()` + `ServeHTTP` without allocating it and without a real 2 GB transfer cost in CI time (an `io.Reader` that generates bytes and counts reads, passed as `httptest.NewRequest` body; `ContentLength` set or `-1`; HTTP/2 shape via `ProtoMajor = 2`). Runtime per case not measured.
- What "consumes at most `limit + 1` bytes before handing off to next" means for each case: AppSec over-limit forwards the rest to `next` (so the counter must be sampled when `next` is entered, or `next` must not read); ModSec over-limit answers 413 and `next` is not called; with both legs the expected bound is the larger limit + 1 (ModSec re-reads from the buffered prefix) — not measured.
- Whether the AppSec and ModSec backends in that test must be live (`httptest` listeners) for `New()` to publish the legs, and whether the test can run without the sidecar answering.
- `math.MaxInt64` branch in `bufferBody` (`limit` at max reads the whole body): only reachable by explicit configuration; whether the control case uses it.
- Whether `SetReadDeadline` reaches the HTTP/1.1 connection through Traefik v3.7.19 (round 1 recorded the measurement; not re-measured here) and HTTP/3 behaviour.
- External claims not re-measured here: upstream PR #434 head `66efcb3c` and its state; upstream issue #405 state.

## Tensions

- Round 1 says the PR title MUST start with `[NOMERGE] `; round 2 (owner, later) drops it: title is `🚧 ` + gitmoji until pullrequest. Round 2 wins.
- Round 1 left the timeout status to explore; round 2 fixes it (400 `error:body-read-timeout`, no ban, no failure action), which is what the branch implements.
- Round 1 problem text says AppSec failure-action default is `ban`; master now defaults both legs to `passthrough` (`pkg/configuration/configuration.go:292`, `:310`). The bypass is therefore the default on both legs, which round 2 states.
- Round 1 deliverable "document that stripping `Content-Length` no longer skips inspection" vs the repo rule that docs describe the present only (no "no longer"): branch docs `docs/failure-modes.md:174` and `docs/how-it-works.md:123` say "no longer skips inspection". The fact belongs in docs in present tense; the change history belongs in the PR body / release notes.
- Round 2 requirement 2 says "at most `limit + 1` bytes" per case, but with AppSec and ModSec on one router the two limits differ (10 MiB vs 8 MiB defaults); the bound in that case is not a single leg's `limit + 1`.
- Round 2 requirement 1 places the bullet in the README "what this fork adds" list; README is otherwise the overview and links into `docs/` (split by #225). Bullet plus link fits the existing list's pattern (`README.md:12-35`).
- Round 1 decision 7 removes the "unreadable body while backing off is a gate skip" rule; round 1 decision 9 says gate behaviour does not change. Removing the class is the ask; the gate-skip sentence goes as a consequence.
