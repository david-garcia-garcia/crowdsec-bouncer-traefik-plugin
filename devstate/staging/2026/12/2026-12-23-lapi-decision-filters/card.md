## Motivation
Not yet.

## Implementation
Not yet.

## What this changes
**Operators.** None.

**Admin users.** None.

**Developers.** None.

**End users.** None.

## Merge readiness
In progress. 0 items remain.

Priority: unknown — motivation not written
Reviewed head: 3084d0ee
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 1/6 | Not ready |
| CI proof | 1/6 | not seen |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-23-lapi-decision-filters pushed | `git` |
| OpenSpec | filter-lapi-decisions-by-origin-and-scenario | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/280 | pr-host |
| CI | not seen | caller omitted CI snapshot |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_lapi_decision-filters](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/openspec/changes/filter-lapi-decisions-by-origin-and-scenario/proposal.md) — added
- [core_plugin_lapi_reclaim-key](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/openspec/changes/filter-lapi-decisions-by-origin-and-scenario/proposal.md) — modified
- [core_plugin_lapi_scope-union](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/openspec/changes/filter-lapi-decisions-by-origin-and-scenario/proposal.md) — modified


## Deviations from the ask
- taken: values are de-duplicated and sorted "so equivalent configurations share one connection". → two middlewares with equal filters share one decision store and keep one connection each; equivalent spellings keep one middleware's connection across a reload. — `pkg/lapi/identity.go` — the connection key includes the middleware name for every LAPI setting (`core_plugin_lapi_reclaim-key`).. Requester: not asked.


## Follow-up issues
None.

## How this fits together
Ticket 2026-12-23-lapi-decision-filters on branch 2026-12-23-lapi-decision-filters targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/280; CI not seen.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Two middlewares with equal filters: do they share one connection? | additive asked — optional fields in two existing payloads, keys unchanged when empty; Desired 4 | assumed — they share the decision store, not the connection. `OwnershipKey` keeps the middleware name, as `core_plugin_lapi_reclaim-key` requires. Equal filters written differently keep one middleware's connection across a reload. | explore |


## Findings
None.

## Axis review
None.

## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 1 added / 2 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 3084d0ee734b050ec623ce2908f5172150764b81 | Card must match the branch you measured |

### Stored data model
None.
