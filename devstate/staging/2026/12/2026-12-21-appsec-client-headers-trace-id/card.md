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
Reviewed head: b86dfada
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
| Branch | 2026-12-21-appsec-client-headers-trace-id pushed | `git` |
| OpenSpec | none | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/251 | pr-host |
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
Ticket 2026-12-21-appsec-client-headers-trace-id on branch 2026-12-21-appsec-client-headers-trace-id targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/251; CI not seen.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Drop the whole `X-Crowdsec-Appsec-` namespace from the client copy, or only the eight names CrowdSec reads? | additive asked — adds a filter step in the outbound copy this change creates; requirement "Owner decision 1" names dropping every client header in the namespace | assumed — drop the whole namespace, as owner decision 1 and upstream #456 do. Trade-off for the owner: CrowdSec v1.8.3 strips only its eight `forwardedHeaders` before Coraza (`knowledge/research/ext_crowdsec_appsec_transaction-id/`), so today a client header such as `X-Crowdsec-Appsec-Foo` is inspected by AppSec; after this change AppSec no longer sees it, while origin still receives it. It is the same kind of gap the wafhop gotcha warns about. The alternative, dropping only the eight exact names, loses no inspection, but a control header added in a later CrowdSec release could be spoofed until the list catches up. | explore |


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
| Reviewed head | b86dfadafb6fc4dbc3c7550bfa4513774428ae79 | Card must match the branch you measured |

### Stored data model
None.
