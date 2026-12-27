## Motivation
In `stream` and `alone` the plugin downloads the decision list in the background while Traefik applies its configuration. Until that first download ends, a client without a known decision passes, whatever `bouncerLapiFailureAction` says: the stream counts as healthy until a download has failed.

A new Traefik replica therefore serves its first requests without the CrowdSec decisions. An address that CrowdSec bans gets through until the list has arrived, which can take up to `lapiStreamTimeout` (60 seconds) when LAPI is slow. When LAPI starts together with Traefik, the first download fails instead, and clean visitors are banned until the next try, 60 seconds later. Nothing lets an operator hold the replica back until it is ready.

In Kubernetes the problem is easy to miss. Traefik's `/ping` can answer 200 while no application route is loaded, so a pod with the default probes is Ready before it can serve. In a k3s cluster, such a pod was Ready after about 10 seconds with every route still answering 404.

Upstream context: [maxlerebourg/crowdsec-bouncer-traefik-plugin#457](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/457) (open) bounds the wait of upstream's `streamStartupBlock`. This is a separate implementation for this repository.

Priority: P2 — banned clients pass, or clean ones are banned, for up to a minute after each start, with no setting to prevent it

## Implementation
With `lapiStreamStartupWaitSeconds` above `0`, opening the LAPI connection returns only after the first successful download or when that time is over. Traefik swaps in a configuration as a whole, so no route is served before. On a reload the previous routes keep serving, with the decisions they have.

Traefik releases the previous connections before it builds the new ones, so the wait should stay below `reclaimGraceSeconds`; otherwise one WARN line says so.

The limit belongs to the connection. Traefik builds the middleware once per router, and all those calls share one deadline, so ten routers do not wait ten times. A connection whose decisions are already loaded does not wait.

During the wait a failed download is tried again after 1 second instead of 60. When the time runs out, the stream is marked unhealthy, `bouncerLapiFailureAction` takes over, and one WARN line says so. With `lapiUpdateMaxFailure: -1` the stream stays healthy. In `alone` the CAPI login moves into the first download, so it counts against the limit.

The new how-to page gives the Kubernetes probes: readiness and startup on a `/ready` route of the operator's own to `ping@internal`, liveness on `/ping`. Checked in a throwaway k3s cluster with this branch: the pod became Ready only once the routes answered, and the first request of a banned address got 403.

## What this changes
**Operators.** Optional `lapiStreamStartupWaitSeconds` on the middleware that connects to LAPI (default `0`, no wait); in Kubernetes, change the readiness and startup probes with it, as in `docs/how-to/wait-for-decisions-at-startup.md`.
**Admin users.** None.
**Developers.** None.
**End users.** None.

## Merge readiness
Ready for review. 1 items remain.

Priority: P2 — banned clients pass, or clean ones are banned, for up to a minute after each start, with no setting to prevent it
Reviewed head: 2f57ff36
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51987106021 |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-26-stream-startup-wait pushed | `git` |
| OpenSpec | wait-for-first-stream-sync | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/296 | pr-host |
| CI | build 51987106021 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51987106021 | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51987106021 |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_lapi_connection](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-26-stream-startup-wait/openspec/changes/archive/2026-12-26-wait-for-first-stream-sync/proposal.md) — modified
- [core_plugin_lapi_failure-action](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-26-stream-startup-wait/openspec/changes/archive/2026-12-26-wait-for-first-stream-sync/proposal.md) — modified

Completed:
- [core_plugin_lapi_connection](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-26-stream-startup-wait/openspec/specs/core_plugin_lapi_connection/spec.md) — modified
- [core_plugin_lapi_failure-action](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-26-stream-startup-wait/openspec/specs/core_plugin_lapi_failure-action/spec.md) — modified


## Deviations from the ask
None.

## Follow-up issues
- [ ] [LAPI connections have no connect timeout of their own](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-26-stream-startup-wait/knowledge/debt/2026-12-26-lapi-connect-timeout.md) — a LAPI address that drops packets holds one poll for up to `lapiStreamTimeout`, which can use up the startup wait.


## How this fits together
Ticket 2026-12-26-stream-startup-wait on branch 2026-12-26-stream-startup-wait targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/296; CI build 51987106021 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51987106021.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| What happens at the deadline with `lapiUpdateMaxFailure: -1`, which promises never to mark the stream unhealthy? | additive asked — new branch on the new deadline; Desired 6 names the result | assumed — `-1` wins: the stream stays healthy and unknown clients pass, as for failed polls. Any other value marks it unhealthy at the deadline. | explore |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-26-stream-startup-wait/devstate/staging/2026/12/2026-12-26-stream-startup-wait/codereview_standards.md) — 1 total, 0 pending, 1 completed
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-26-stream-startup-wait/devstate/staging/2026/12/2026-12-26-stream-startup-wait/codereview_nitpicks.md) — 0 total, 0 pending, 0 completed
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-26-stream-startup-wait/devstate/staging/2026/12/2026-12-26-stream-startup-wait/codereview_spec.md) — 2 total, 0 pending, 2 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-26-stream-startup-wait/devstate/staging/2026/12/2026-12-26-stream-startup-wait/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-26-stream-startup-wait/devstate/staging/2026/12/2026-12-26-stream-startup-wait/codereview_security.md) — 0 total, 0 pending, 0 completed
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-26-stream-startup-wait/devstate/staging/2026/12/2026-12-26-stream-startup-wait/codereview_performance.md) — 0 total, 0 pending, 0 completed
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-26-stream-startup-wait/devstate/staging/2026/12/2026-12-26-stream-startup-wait/codereview_dead.md) — 0 total, 0 pending, 0 completed
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-26-stream-startup-wait/devstate/staging/2026/12/2026-12-26-stream-startup-wait/codereview_coverage.md) — 2 total, 0 pending, 2 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 4 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 2f57ff36335919a16d46330d0663f2b8691fb2b4 | Card must match the branch you measured |

### Stored data model
None.
