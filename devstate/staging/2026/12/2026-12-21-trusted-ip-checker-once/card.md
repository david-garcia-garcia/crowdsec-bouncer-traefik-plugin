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
In progress. 1 items remain.

Priority: unknown — motivation not written
Reviewed head: f9eb9cbf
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
| Branch | 2026-12-21-trusted-ip-checker-once pushed | `git` |
| OpenSpec | build-trusted-ip-checkers-once | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/254 | pr-host |
| CI | not seen | caller omitted CI snapshot |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_ip_radix-lookup](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-trusted-ip-checker-once/openspec/changes/build-trusted-ip-checkers-once/proposal.md) — modified


## Deviations from the ask
None.

## Follow-up issues
- [ ] [Speed up iplookup trie construction under yaegi](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-trusted-ip-checker-once/knowledge/debt/2026-12-21-iplookup-trie-build-under-yaegi.md) — building the `iplookup` trie under yaegi is about 10.7x upstream's slice; the fix belongs in `traefik-middleware-utilities`, which this ticket does not change.


## How this fits together
Ticket 2026-12-21-trusted-ip-checker-once on branch 2026-12-21-trusted-ip-checker-once targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/254; CI not seen.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| How does a test observe that each list is built exactly once per instance without a production counter? | additive incidental — adds an unexported package-level builder variable in `pkg/configuration`; no criterion names the seam (criterion 3 names only the outcome) | assumed — `var newChecker = ip.NewChecker` in `pkg/configuration`; the test swaps it for a counting wrapper. `bouncer.New` reuse is proven by pointer identity. Root `plugin.go` wiring is covered by the compiler (the only path to a checker is the `ValidateParams` return) and by the mutation check. | explore |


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
| Reviewed head | f9eb9cbfb98cc0efae7bb12f0608d50b101a3d27 | Card must match the branch you measured |

### Stored data model
None.
