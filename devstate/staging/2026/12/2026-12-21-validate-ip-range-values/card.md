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
Reviewed head: 6c4bc58d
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
| Branch | 2026-12-21-validate-ip-range-values pushed | `git` |
| OpenSpec | skip-invalid-ip-and-range-values | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/256 | pr-host |
| CI | not seen | caller omitted CI snapshot |
| Local tests | none | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_decisions_scopes](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-validate-ip-range-values/openspec/changes/skip-invalid-ip-and-range-values/proposal.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-21-validate-ip-range-values on branch 2026-12-21-validate-ip-range-values targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/256; CI not seen.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Should an Ip-scoped wider CIDR (e.g. `10.0.0.0/8`), keyed verbatim today, be skipped too? | bounded asked — changes `IPCacheKey` (1 call path, enumerated above); requirement Owner decision "not an IP (nor a /32 or /128 host CIDR) is skipped" | assumed — skip it with the other non-IP values; a verbatim CIDR slot never matched a client lookup (lookup keys on the client address string), and update the pinned `10.0.0.0/8` row in `zzz_ipcachekey_test.go`. | explore |


## Findings
None.

## Axis review
None.

## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 1 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 6c4bc58d14c2d85ac4a71ebc8589a5ed0e0669d0 | Card must match the branch you measured |

### Stored data model
None.
