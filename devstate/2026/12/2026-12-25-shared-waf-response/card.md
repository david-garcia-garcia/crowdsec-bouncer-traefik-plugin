## Motivation
When ModSecurity blocks a request, the visitor gets the block page that the sidecar produced. AppSec does the same job with the page CrowdSec asks to serve. AppSec reads its response whole and then writes it. ModSec copies the page to the visitor while the connection to the sidecar is still open.

So the visitor's reading speed decides how long a sidecar connection is held, and there are 128 of them by default. Measured in Traefik with a 0.86 MB page: 140 clients that stop reading take all the connections, and an unrelated request waits 9.07 s, until `modsecHttpTimeout` frees them. A client that reads slowly gets 561 KB of 864 KB when that timeout expires, and nothing is logged. Pages of a few hundred bytes, such as the stock CRS ones, fit in the network buffers and do not show this.

A second gap: a response from AppSec over 1 MiB with a status other than 200 was never reported to the backoff gate. When that request was the probe that ends a backoff, the gate kept skipping AppSec until the probe expired.

Priority: P2 — it affects deployments whose sidecar serves large pages; small pages do not trigger it

## Implementation
Both legs follow the same steps: read the WAF response whole up to 1 MiB, release the WAF connection, then write to the client. The read and the release are two small functions in `pkg/wafhop` that both legs call. `Inspect` returns the block in memory, so nothing holds the sidecar when the bouncer writes.

The write stays in one function per leg, with the same steps. AppSec also has cookies, a `Content-Type` default and a status clamp, and its remediation header wins over the one in the envelope, while on ModSec the sidecar's wins. One function would need a flag for each.

A ModSec block whose page is over 1 MiB, or does not arrive whole, stays a block: the visitor gets the plugin's ban page. The failure action does not apply, because the sidecar's status is the verdict and the default, `passthrough`, would let the request through. AppSec does apply it to a broken response, because its verdict is in the body.

Same lab with this change: the unrelated request waits 0.00 s and the slow client gets the whole page. The cost is memory: 205 MiB of heap in use with those 140 stalled clients, against 95 MiB.

Expected conflicts, all small: the separate write-deadline change (the write calls in `bouncer_serve_modsec.go` and `bouncer_serve_appsec_verdict.go`), #285 (`pkg/appsec/query.go`, next to the response read) and #286 (`bouncer_serve_modsec.go`). #285 also makes AppSec treat a client that leaves during the response read as gone, as ModSec does here, so this change does not repeat it.

## What this changes
**Operators.** A ModSecurity block page over 1 MiB is replaced by the ban page, with WARN `crowdsec modsec block page unusable`. A page that could not be sent to the client is logged as WARN.
**Admin users.** None.
**Developers.** `modsecurity.Inspect` returns `*modsecurity.Block` instead of `*http.Response`, and `WriteBlock` returns the write error.
**End users.** A slow client gets the whole block page.

## Merge readiness
Ready for review. 0 items remain.

Priority: P2 — it affects deployments whose sidecar serves large pages; small pages do not trigger it
Reviewed head: 478d17b3
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51749362204 |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-25-shared-waf-response pushed | `git` |
| OpenSpec | read-waf-response-before-relay | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/289 | pr-host |
| CI | build 51749362204 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51749362204 | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51749362204 |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_modsecurity_inspect](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-shared-waf-response/openspec/changes/archive/2026-12-25-read-waf-response-before-relay/proposal.md) — modified
- [core_plugin_wafhop_shared-response](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-shared-waf-response/openspec/changes/archive/2026-12-25-read-waf-response-before-relay/proposal.md) — added

Completed:
- [core_plugin_modsecurity_inspect](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-shared-waf-response/openspec/specs/core_plugin_modsecurity_inspect/spec.md) — modified
- [core_plugin_wafhop_shared-response](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-shared-waf-response/openspec/specs/core_plugin_wafhop_shared-response/spec.md) — added


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-25-shared-waf-response on branch 2026-12-25-shared-waf-response targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/289; CI build 51749362204 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51749362204.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| What does ModSec answer when the block page is over the cap, or the sidecar fails in the middle of it? | bounded asked — one call site (`serveModSec`), enumerated; requirement Desired lines 3 and 4 | assumed — the block stands and the visitor gets the plugin's ban page (`bouncerRemediationStatusCode`, reason `MODSEC`, header `a=ban,r=modsec`), with one debounced WARN. The failure action does not apply: the sidecar's status is the verdict, and the default `passthrough` would let a request through that CRS blocked. | explore |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-shared-waf-response/devstate/staging/2026/12/2026-12-25-shared-waf-response/codereview_standards.md) — 0 total, 0 pending, 0 completed
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-shared-waf-response/devstate/staging/2026/12/2026-12-25-shared-waf-response/codereview_nitpicks.md) — 0 total, 0 pending, 0 completed
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-shared-waf-response/devstate/staging/2026/12/2026-12-25-shared-waf-response/codereview_spec.md) — 1 total, 0 pending, 1 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-shared-waf-response/devstate/staging/2026/12/2026-12-25-shared-waf-response/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-shared-waf-response/devstate/staging/2026/12/2026-12-25-shared-waf-response/codereview_security.md) — 0 total, 0 pending, 0 completed
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-shared-waf-response/devstate/staging/2026/12/2026-12-25-shared-waf-response/codereview_performance.md) — 1 total, 0 pending, 0 completed, 1 skipped
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-shared-waf-response/devstate/staging/2026/12/2026-12-25-shared-waf-response/codereview_dead.md) — 0 total, 0 pending, 0 completed
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-shared-waf-response/devstate/staging/2026/12/2026-12-25-shared-waf-response/codereview_coverage.md) — 1 total, 0 pending, 1 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 2 added / 2 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 478d17b333294c5bc92f5ee8575fcf3d8e6baf11 | Card must match the branch you measured |

### Stored data model
None.
