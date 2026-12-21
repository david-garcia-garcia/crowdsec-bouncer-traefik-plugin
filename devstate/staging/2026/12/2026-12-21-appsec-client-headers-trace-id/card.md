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
Ready for review. 0 items remain.

Priority: unknown — motivation not written
Reviewed head: 0ab513b7
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50735928198 |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-21-appsec-client-headers-trace-id pushed | `git` |
| OpenSpec | drop-appsec-client-headers-and-forward-trace-id | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/251 | pr-host |
| CI | build 50735928198 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50735928198 | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50735928198 |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_appsec_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/openspec/changes/drop-appsec-client-headers-and-forward-trace-id/proposal.md) — modified
- [core_plugin_middleware_bouncer](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/openspec/changes/drop-appsec-client-headers-and-forward-trace-id/proposal.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/openspec/changes/drop-appsec-client-headers-and-forward-trace-id/proposal.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-21-appsec-client-headers-trace-id on branch 2026-12-21-appsec-client-headers-trace-id targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/251; CI build 50735928198 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50735928198.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Should the docs warning also mention CRS sampling? | additive asked — one sentence in docs this change writes; requirement "Owner decision 3" names the trusted-proxy warning | assumed — yes, one sentence: when CRS sampling is below 100 %, whoever picks the transaction id also picks whether CRS inspects the request (CRS rule 901410 hashes `UNIQUE_ID`). This is one more reason the header must come from a trusted proxy or CDN. | explore |


## Findings
None.

## Axis review
None.

## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 3 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 0ab513b72b69968de9435b8821aee766d9e6ea30 | Card must match the branch you measured |

### Stored data model
None.
