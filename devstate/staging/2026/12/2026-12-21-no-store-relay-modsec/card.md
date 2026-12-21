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
Reviewed head: a411701d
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
| Branch | 2026-12-21-no-store-relay-modsec pushed | `git` |
| OpenSpec | default-no-store-on-relayed-waf-responses | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/252 | pr-host |
| CI | not seen | caller omitted CI snapshot |
| Local tests | none | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_appsec_bot-detection](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-no-store-relay-modsec/openspec/changes/default-no-store-on-relayed-waf-responses/proposal.md) — modified
- [core_plugin_modsecurity_inspect](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-no-store-relay-modsec/openspec/changes/default-no-store-on-relayed-waf-responses/proposal.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-21-no-store-relay-modsec on branch 2026-12-21-no-store-relay-modsec targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/252; CI not seen.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Does the CRS sidecar image (`owasp/modsecurity-crs:4.3.0-apache-alpine`) send its own Cache-Control on a 403 block? | additive asked — adds one assertion to an existing e2e test; requirement Tests line "ModSec 404 without Cache-Control gets no-store" | assumed — Apache error pages normally carry no Cache-Control, so the e2e asserts `no-cache, no-store` on the CRS 403. If the real image sends one, implement asserts that the sidecar value is kept instead; the unit tests carry both cases either way. | explore |


## Findings
None.

## Axis review
None.

## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 2 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | a411701db7152c2543ef9a4ef079929aaa08c6fa | Card must match the branch you measured |

### Stored data model
None.
