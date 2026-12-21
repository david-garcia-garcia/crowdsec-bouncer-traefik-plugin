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
Reviewed head: dfff8fc7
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
| Branch | 2026-12-21-timeouts-as-durations pushed | `git` |
| OpenSpec | none | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/253 | pr-host |
| CI | not seen | caller omitted CI snapshot |
| Local tests | none | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
None.

## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-21-timeouts-as-durations on branch 2026-12-21-timeouts-as-durations targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/253; CI not seen.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Should the plugin itself fail at startup when a removed timeout key is present, given Traefik silently ignores it? | additive incidental — adds one `,remain` field and one check in `ValidateParams`; no requirement line asks for a failure (the spec only asks for the migration table when Traefik ignores the key) | assumed — yes, for the six keys this change removes only: the router fails with an error naming the configured key and its replacement (measured: Traefik v3.7.19 ignores unknown keys silently, and a `,remain` field lets `New` see them). A silent fallback to the new `2s` defaults after an upgrade is the failure this prevents. The PR body still carries the migration table. Owner may prefer silent ignore plus the table only. | explore |


## Findings
None.

## Axis review
None.

## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | none | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | dfff8fc722263be37c3779f15682a6d14b9dd0b6 | Card must match the branch you measured |

### Stored data model
None.
