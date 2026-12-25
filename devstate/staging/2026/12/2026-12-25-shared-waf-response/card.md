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
Reviewed head: 82c2c876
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
| Branch | 2026-12-25-shared-waf-response pushed | `git` |
| OpenSpec | read-waf-response-before-relay | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/289 | pr-host |
| CI | not seen | caller omitted CI snapshot |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_modsecurity_inspect](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-shared-waf-response/openspec/changes/read-waf-response-before-relay/proposal.md) — modified
- [core_plugin_wafhop_shared-response](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-25-shared-waf-response/openspec/changes/read-waf-response-before-relay/proposal.md) — added


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-25-shared-waf-response on branch 2026-12-25-shared-waf-response targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/289; CI not seen.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| What does ModSec answer when the block page is over the cap, or the sidecar fails in the middle of it? | bounded asked — one call site (`serveModSec`), enumerated; requirement Desired lines 3 and 4 | assumed — the block stands and the visitor gets the plugin's ban page (`bouncerRemediationStatusCode`, reason `MODSEC`, header `a=ban,r=modsec`), with one debounced WARN. The failure action does not apply: the sidecar's status is the verdict, and the default `passthrough` would let a request through that CRS blocked. | explore |


## Findings
None.

## Axis review
None.

## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 1 added / 1 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 82c2c876bbef35273b8bb0d35305de3f817f1a25 | Card must match the branch you measured |

### Stored data model
None.
