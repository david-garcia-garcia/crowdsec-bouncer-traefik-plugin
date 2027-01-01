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
Reviewed head: 7dac9351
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
| Branch | 2027-01-01-observe-only pushed | `git` |
| OpenSpec | none | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/344 | pr-host |
| CI | not seen | caller omitted CI snapshot |
| Local tests | none | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
None.

## Deviations from the ask
- taken: let a body that missed the read deadline through when it can be forwarded whole, else keep the 400. → an observed leg waits for the body without cutting the read, which lifts the "no goroutine on this path" constraint for observed legs only. — `pkg/wafhop/body.go` — a cut body cannot be resumed on HTTP/1.1 or HTTP/2, so forwarding it whole is only possible without the cut.. Requester: not asked.


## Follow-up issues
None.

## How this fits together
Ticket 2027-01-01-observe-only on branch 2027-01-01-observe-only targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/344; CI not seen.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| What is the header format of an observed verdict, alone, several at once, and with a later leg that blocks? | additive asked — new members on an existing dictionary, no existing value changes; Desired rule 6 | assumed — `would-<source>=<action>;r=<reason>...`, `a` stays what was done. Parameters over flat keys is a choice of style, cheap to change before release. | explore |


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
| Reviewed head | 7dac935177720ee621c1c3bde2f544a9647057bc | Card must match the branch you measured |

### Stored data model
None.
