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
Reviewed head: 6fa4a232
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
| OpenSpec | timeouts-as-durations | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/253 | pr-host |
| CI | not seen | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/253/checks |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [build_e2e_pester_crowdsec-stack](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/timeouts-as-durations/proposal.md) — modified
- [core_plugin_appsec_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/timeouts-as-durations/proposal.md) — modified
- [core_plugin_appsec_failure-action](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/timeouts-as-durations/proposal.md) — modified
- [core_plugin_lapi_admission-gate](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/timeouts-as-durations/proposal.md) — modified
- [core_plugin_lapi_connection](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/timeouts-as-durations/proposal.md) — modified
- [core_plugin_lapi_reclaim-key](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/timeouts-as-durations/proposal.md) — modified
- [core_plugin_middleware_bouncer](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/timeouts-as-durations/proposal.md) — modified
- [core_plugin_middleware_captcha-assessments](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/timeouts-as-durations/proposal.md) — modified
- [core_plugin_middleware_captcha-eucaptcha-verify](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/timeouts-as-durations/proposal.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/timeouts-as-durations/proposal.md) — modified
- [core_plugin_modsecurity_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/timeouts-as-durations/proposal.md) — modified
- [core_plugin_modsecurity_inspect](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/timeouts-as-durations/proposal.md) — modified
- [core_plugin_wafhop_shared-request](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/timeouts-as-durations/proposal.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-21-timeouts-as-durations on branch 2026-12-21-timeouts-as-durations targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/253; CI not seen.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Two `http.Client` values over one transport, or per-request deadlines? | bounded asked — same 4 call sites; Owner table row `lapiStreamTimeout` | assumed — two clients sharing one `*http.Transport`; the leg stays one shared instance and both timeouts join its Open key. | explore |


## Findings
None.

## Axis review
None.

## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 13 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 6fa4a2328c9472e2c0c553f83fc7647e5a87501b | Card must match the branch you measured |

### Stored data model
None.
