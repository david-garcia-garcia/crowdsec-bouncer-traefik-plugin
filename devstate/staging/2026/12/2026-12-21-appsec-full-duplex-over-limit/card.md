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
Ready for review. 0 items remain.

Priority: unknown — motivation not written
Reviewed head: 8abd55d7
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50716767775 |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-21-appsec-full-duplex-over-limit pushed | `git` |
| OpenSpec | forward-whole-body-after-truncated-appsec-read | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/250 | pr-host |
| CI | build 50716767775 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50716767775 | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50716767775 |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_appsec_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-full-duplex-over-limit/openspec/changes/forward-whole-body-after-truncated-appsec-read/proposal.md) — modified
- [core_plugin_wafhop_shared-request](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-full-duplex-over-limit/openspec/changes/forward-whole-body-after-truncated-appsec-read/proposal.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-21-appsec-full-duplex-over-limit on branch 2026-12-21-appsec-full-duplex-over-limit targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/250; CI build 50716767775 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50716767775.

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
| Specs in this PR | 0 added / 2 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 8abd55d76cb6c711ce8fe3152cf6314089745ca6 | Card must match the branch you measured |

### Stored data model
None.
