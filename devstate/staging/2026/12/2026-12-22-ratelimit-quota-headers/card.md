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
Reviewed head: 2a41dea3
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
| Branch | 2026-12-22-ratelimit-quota-headers pushed | `git` |
| OpenSpec | none | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/269 | pr-host |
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
Ticket 2026-12-22-ratelimit-quota-headers on branch 2026-12-22-ratelimit-quota-headers targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/269; CI not seen.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Which header names: Traefik's `X-RateLimit-*`, or the `RateLimit-*` the owner wrote? | additive asked — new response headers, no existing caller; Desired "send rate-limit quota headers ... following the model of Traefik's distributed rate limit" | assumed — `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Period`, `X-RateLimit-Reset`, the names on the Traefik Hub page of the middleware the owner named as the model. Go sends them as `X-Ratelimit-Limit` and so on over HTTP/1.1; names ignore case. The IETF `RateLimit` and `RateLimit-Policy` fields are a draft with another syntax and stay out. | explore |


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
| Reviewed head | 2a41dea302ac339a9e6c7847fcfee39bb6ce19c0 | Card must match the branch you measured |

### Stored data model
None.
