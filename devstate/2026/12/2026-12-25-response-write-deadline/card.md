## Motivation
The plugin answers some requests itself: ban page, captcha page, AppSec page or challenge, ModSecurity block, plain-text errors. It wrote those responses with no time limit, and Traefik sets none by default (`writeTimeout` is 0).

A client that asks for a page and then stops reading keeps the request, its goroutine and the page in memory until it leaves. Measured on Traefik v3.8.3: 1,000 such requests for a 288 KB AppSec page keep about 930 MiB resident, against about 210 MiB when the same pages are read. Over HTTP/2, a client can also hold a 1.3 KB ban page.

An operator can already bound this with Traefik's entry point `writeTimeout`, but that limit also cuts long downloads of the application.

Priority: P2 — a few clients can hold memory on a proxy that does not set `writeTimeout`, and a workaround exists

## Implementation
All responses of the plugin go through one writer, `pkg/answerwriter`, built in `Bouncer.ServeHTTP`. It sets a write deadline when the response starts, flushes the response inside it, and clears it so the connection can be reused. The request passed to the application gets the original writer and has no such limit.

The limit is `bouncerResponseWriteTimeout`, `30s` by default. A shorter Traefik `writeTimeout`, on the entry point or on the router, still applies. Pages of up to 4 KB keep their `Content-Length`.

Tested: a client that stops reading, a second request on the same connection after the deadline, and a slow response of the application, over HTTP/1.1 and HTTP/2, compiled and under Yaegi v0.16.3. In Traefik v3.8.3 with a 3 s limit, 100 to 200 stalled requests on each kind of page (AppSec, ModSecurity, ban, captcha) ended after 3 s.

Not covered by the limit:
- How many responses are written at once. A burst still needs the memory of all of them. The docs recommend a limit of simultaneous requests per client, such as Traefik's `inFlightReq`, which was not tested here.
- An HTTP/2 client that stops reading its TCP connection behind a large window. Traefik's own `writeTimeout` does not cut it either (measured).
- An HTTP/1.1 client that never finishes sending a small request body (up to 256 KiB): Traefik's `readTimeout` releases it, as before. If it finishes after the limit, it no longer gets the page.
- Traefik before v3.7.17, where the response is written without a limit. HTTP/3 was not tested.

A parallel change to how AppSec and ModSecurity responses are read touches the same lines of `handleAppsecResponseServeHTTP`. Expect a small conflict there; neither pull request needs the other.

## What this changes
**Operators.** New setting `bouncerResponseWriteTimeout` (`30s`, per router, cannot be turned off). A client that needs more than 30 seconds to download a page of the plugin is now cut; raise the setting for large pages. New WARN `client did not receive the response before the write deadline; response cut`, at most every 5 seconds. A client that closes the connection is now logged at DEBUG, not WARN (AppSec and ban page) or INFO (captcha page).
**Admin users.** None.
**Developers.** A new step that answers a request goes in `answerRequest`. It gets its response controller from `answerwriter.Controller(rw)` and does not log client write errors.
**End users.** None.

## Merge readiness
Ready for review. 0 items remain.

Priority: P2 — a few clients can hold memory on a proxy that does not set `writeTimeout`, and a workaround exists
Reviewed head: 784e8407
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51749545378 |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-25-response-write-deadline pushed | `git` |
| OpenSpec | bound-own-response-writes | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/290 | pr-host |
| CI | build 51749545378 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51749545378 | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51749545378 |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_middleware_bouncer](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-response-write-deadline/openspec/changes/archive/2026-12-25-bound-own-response-writes/proposal.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-response-write-deadline/openspec/changes/archive/2026-12-25-bound-own-response-writes/proposal.md) — modified

Completed:
- [core_plugin_middleware_bouncer](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-response-write-deadline/openspec/specs/core_plugin_middleware_bouncer/spec.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-response-write-deadline/openspec/specs/core_plugin_middleware_config-validation/spec.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-25-response-write-deadline on branch 2026-12-25-response-write-deadline targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/290; CI build 51749545378 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51749545378.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| What happens to an HTTP/2 client that opens a large window and never reads the TCP connection? | additive asked — no contract moves; Desired 2 | assumed — not cut. The stream reset waits for the same blocked connection, and Traefik's own entrypoint `writeTimeout` does not cut it either (measured). The docs name this limit and recommend a concurrency limit per client. | explore |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-response-write-deadline/devstate/2026/12/2026-12-25-response-write-deadline/codereview_standards.md) — 0 total, 0 pending, 0 completed
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-response-write-deadline/devstate/2026/12/2026-12-25-response-write-deadline/codereview_nitpicks.md) — 1 total, 0 pending, 1 completed
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-response-write-deadline/devstate/2026/12/2026-12-25-response-write-deadline/codereview_spec.md) — 0 total, 0 pending, 0 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-response-write-deadline/devstate/2026/12/2026-12-25-response-write-deadline/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-response-write-deadline/devstate/2026/12/2026-12-25-response-write-deadline/codereview_security.md) — 0 total, 0 pending, 0 completed
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-response-write-deadline/devstate/2026/12/2026-12-25-response-write-deadline/codereview_performance.md) — 0 total, 0 pending, 0 completed
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-response-write-deadline/devstate/2026/12/2026-12-25-response-write-deadline/codereview_dead.md) — 0 total, 0 pending, 0 completed
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-response-write-deadline/devstate/2026/12/2026-12-25-response-write-deadline/codereview_coverage.md) — 1 total, 0 pending, 1 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 4 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 784e840772032d77bb729b15919b7a8967408223 | Card must match the branch you measured |

### Stored data model
None.
