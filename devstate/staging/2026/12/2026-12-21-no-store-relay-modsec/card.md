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
Reviewed head: 6d61d194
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
| Branch | 2026-12-21-no-store-relay-modsec pushed | `git` |
| OpenSpec | default-no-store-on-relayed-waf-responses | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/252 | pr-host |
| CI | build cb84a920 in progress | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/252/checks |
| Local tests | passed | handoff.yaml localTests |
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
Ticket 2026-12-21-no-store-relay-modsec on branch 2026-12-21-no-store-relay-modsec targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/252; CI build cb84a920 in progress.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Should plugin-written non-ban answers (404 on an unanswered challenge path, 413, body-read timeout) also get no-store? | additive incidental — would add headers to answers no criterion names; requirement lists them under Out of scope | assumed — not taken. A 404 is heuristically cacheable, so this is a possible follow-up for the owner, not part of this change. | explore |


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
| Reviewed head | 6d61d19469841b35719f3355b3e53f3e01581961 | Card must match the branch you measured |

### Stored data model
None.
