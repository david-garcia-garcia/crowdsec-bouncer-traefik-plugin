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
Reviewed head: 091c1055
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
| OpenSpec | observe-only-mode | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/344 | pr-host |
| CI | not seen | caller omitted CI snapshot |
| Local tests | not-run | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [build_e2e_pester_crowdsec-stack](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/observe-only-mode/proposal.md) — modified
- [core_plugin_lapi_failure-action](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/observe-only-mode/proposal.md) — modified
- [core_plugin_lapi_usage-metrics](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/observe-only-mode/proposal.md) — modified
- [core_plugin_middleware_bouncer](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/observe-only-mode/proposal.md) — modified
- [core_plugin_middleware_captcha-routing](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/observe-only-mode/proposal.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/observe-only-mode/proposal.md) — modified
- [core_plugin_middleware_observe-only](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/observe-only-mode/proposal.md) — added
- [core_plugin_modsecurity_inspect](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/observe-only-mode/proposal.md) — modified
- [core_plugin_ratelimit_buckets](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/observe-only-mode/proposal.md) — modified
- [core_plugin_ratelimit_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/observe-only-mode/proposal.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2027-01-01-observe-only on branch 2027-01-01-observe-only targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/344; CI not seen.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| What does the redirect of a leftover captcha form write? | additive asked — one new reason; owner decision of 2027-01-01 on captcha forms | assumed — `a=captcha,r=unchecked` and the leg states, without `m`, because the plugin did answer. Not `r=solved`: nothing was validated, and a dashboard that counts solves would count it. A later enforcing captcha still validates its own form, so the redirect happens only right before `next`, with a usable captcha, no `bypassCaptcha` rule, and a `Content-Length` (a stream is never read for the marker). | explore |


## Findings
None.

## Axis review
None.

## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 1 added / 9 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 091c105569e3f78eb5c6b2b6312cf060722276d4 | Card must match the branch you measured |

### Stored data model
None.
