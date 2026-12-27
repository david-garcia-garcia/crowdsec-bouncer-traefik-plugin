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
Reviewed head: a8c36c22
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 3/6 | Limited confidence |
| CI proof | 3/6 | in progress |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-27-failed-open-legs-header pushed | `git` |
| OpenSpec | report-leg-states-in-verdict-header | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/307 | pr-host |
| CI | build 52110910625 in progress | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/52110910625 |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [build_e2e_pester_crowdsec-stack](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-failed-open-legs-header/openspec/changes/report-leg-states-in-verdict-header/proposal.md) — modified
- [core_plugin_lapi_failure-action](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-failed-open-legs-header/openspec/changes/report-leg-states-in-verdict-header/proposal.md) — modified
- [core_plugin_middleware_bouncer](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-failed-open-legs-header/openspec/changes/report-leg-states-in-verdict-header/proposal.md) — modified
- [core_plugin_middleware_captcha-routing](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-failed-open-legs-header/openspec/changes/report-leg-states-in-verdict-header/proposal.md) — modified
- [core_plugin_middleware_captcha-widget](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-failed-open-legs-header/openspec/changes/report-leg-states-in-verdict-header/proposal.md) — modified
- [core_plugin_modsecurity_inspect](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-failed-open-legs-header/openspec/changes/report-leg-states-in-verdict-header/proposal.md) — modified
- [core_plugin_ratelimit_buckets](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-failed-open-legs-header/openspec/changes/report-leg-states-in-verdict-header/proposal.md) — modified
- [core_plugin_ratelimit_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-failed-open-legs-header/openspec/changes/report-leg-states-in-verdict-header/proposal.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-27-failed-open-legs-header on branch 2026-12-27-failed-open-legs-header targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/307; CI build 52110910625 in progress.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Which value does `lapi` take for each LAPI failure, given that `failure` hides which one happened on a passed request? | additive asked — new key values; requirement "Requested behavior" fixes the five values | assumed — `failure` for an unreachable LAPI, an unhealthy stream and a failed cache read. The Traefik log tells them apart: `stream became unhealthy`, `serveLAPI:Get`, and DEBUG `serveLAPI:LiveLookup`. When an action answers, `r` still names the failure. | explore |


## Findings
None.

## Axis review
None.

## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 8 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | a8c36c2252c970417c281414d1b5671abeaad9d1 | Card must match the branch you measured |

### Stored data model
None.
