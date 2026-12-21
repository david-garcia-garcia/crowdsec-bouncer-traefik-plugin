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
Reviewed head: b5f886eb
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
| Branch | 2026-12-21-appsec-full-duplex-over-limit pushed | `git` |
| OpenSpec | none | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/250 | pr-host |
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
Ticket 2026-12-21-appsec-full-duplex-over-limit on branch 2026-12-21-appsec-full-duplex-over-limit targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/250; CI not seen.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| What does `EnableFullDuplex` do on HTTP/3 (quic-go writer) behind Traefik v3.7.19? | additive asked — one new call in `ServeHTTP`, no existing caller changes; owner decision 1 ("On error: debug log only") | assumed — not measured. If the quic-go writer has no `EnableFullDuplex`, the controller returns `ErrNotSupported` and the bouncer logs it at debug and still calls next. HTTP/3 streams have no HTTP/1 drain-before-write rule, so there is nothing to turn off there. | explore |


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
| Reviewed head | b5f886ebec6bcc2541eb1bac3b3f3f5654b40392 | Card must match the branch you measured |

### Stored data model
None.
