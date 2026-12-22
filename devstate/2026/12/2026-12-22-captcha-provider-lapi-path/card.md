## Motivation
An operator turns on a captcha or puts LAPI behind a reverse proxy, writes a value that looks complete, and gets a middleware that does not work and does not say why.

Captcha: `captchaEnabled: true` without a `captchaProvider` passed validation. The middleware then failed to load with `reclaim: create "captcha:owner:...": panic: runtime error: invalid memory address or nil pointer dereference`. The message names no setting, so the operator has nothing to correct.

LAPI path: `lapiPath: /lapi` made the plugin request `/lapiv1/decisions`, `/lapiv1/decisions/stream`, and `/lapiv1/usage-metrics`. Only `/lapi/` worked. Every lookup missed the API, so `bouncerLapiFailureAction` (default `ban`) applied to the traffic. The two spellings also counted as two LAPI addresses, with separate decision caches.

Left alone, each new setup that omits the provider or the slash repeats the same search through unrelated errors.

Priority: P2 — real operator pain at setup, with a workaround (set the provider, add the slash)

## Implementation
`ValidateParams` checks the provider of an enabled captcha before the allowlist, and an empty value is not on that list. The captcha client stores its logger before its early return, so a client built without a provider is disabled instead of crashing.

`lapi.Prepare` appends the missing slash to `lapiPath`. It already owns the LAPI address in `alone` and runs before the connection, the decision cache identity, and the reclaim key read the path, so the three request builders and the identity code did not change. `appsecPath` was checked: the plugin appends nothing to it, so it does not have this defect.

## What this changes
**Operators.** `captchaEnabled: true` without `captchaProvider` stops startup with `CaptchaProvider: cannot be empty when CaptchaEnabled is true`; `lapiPath` works with or without the trailing slash. A config that sets `lapiPath: ""` explicitly and uses Redis fills a new key prefix on its next start.

**Admin users.** None.

**Developers.** `LapiPath` always ends with `/` after `lapi.Prepare`; code that appends a route to it relies on that.

**End users.** None.

## Merge readiness
Ready for review. 0 items remain.

Priority: P2 — real operator pain at setup, with a workaround (set the provider, add the slash)
Reviewed head: 520023ba
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51044209869 |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-22-captcha-provider-lapi-path pushed | `git` |
| OpenSpec | reject-captcha-without-provider-and-normalise-lapi-path | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/273 | pr-host |
| CI | build 51044209869 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51044209869 | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51044209869 |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_lapi_connection](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-captcha-provider-lapi-path/openspec/changes/archive/2026-12-22-reject-captcha-without-provider-and-normalise-lapi-path/proposal.md) — modified
- [core_plugin_middleware_captcha-enterprise-config](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-captcha-provider-lapi-path/openspec/changes/archive/2026-12-22-reject-captcha-without-provider-and-normalise-lapi-path/proposal.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-captcha-provider-lapi-path/openspec/changes/archive/2026-12-22-reject-captcha-without-provider-and-normalise-lapi-path/proposal.md) — modified

Completed:
- [core_plugin_lapi_connection](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-captcha-provider-lapi-path/openspec/specs/core_plugin_lapi_connection/spec.md) — modified
- [core_plugin_middleware_captcha-enterprise-config](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-captcha-provider-lapi-path/openspec/specs/core_plugin_middleware_captcha-enterprise-config/spec.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-captcha-provider-lapi-path/openspec/specs/core_plugin_middleware_config-validation/spec.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-22-captcha-provider-lapi-path on branch 2026-12-22-captcha-provider-lapi-path targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/273; CI build 51044209869 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51044209869.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Is a missing leading slash (`lapi/`) normalised as well? | additive incidental — not in the requirement | assumed — no; Go's URL type adds the leading slash to the request, so the URL is right. Only the reclaim key differs between `lapi/` and `/lapi/`. | explore |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-captcha-provider-lapi-path/devstate/2026/12/2026-12-22-captcha-provider-lapi-path/codereview_standards.md) — 2 total, 0 pending, 2 completed
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-captcha-provider-lapi-path/devstate/2026/12/2026-12-22-captcha-provider-lapi-path/codereview_nitpicks.md) — 0 total, 0 pending, 0 completed
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-captcha-provider-lapi-path/devstate/2026/12/2026-12-22-captcha-provider-lapi-path/codereview_spec.md) — 0 total, 0 pending, 0 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-captcha-provider-lapi-path/devstate/2026/12/2026-12-22-captcha-provider-lapi-path/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-captcha-provider-lapi-path/devstate/2026/12/2026-12-22-captcha-provider-lapi-path/codereview_security.md) — 0 total, 0 pending, 0 completed
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-captcha-provider-lapi-path/devstate/2026/12/2026-12-22-captcha-provider-lapi-path/codereview_performance.md) — 0 total, 0 pending, 0 completed
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-captcha-provider-lapi-path/devstate/2026/12/2026-12-22-captcha-provider-lapi-path/codereview_dead.md) — 0 total, 0 pending, 0 completed
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-captcha-provider-lapi-path/devstate/2026/12/2026-12-22-captcha-provider-lapi-path/codereview_coverage.md) — 0 total, 0 pending, 0 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 6 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 520023bab143584ddd25dd3841e207c3cb0bc71a | Card must match the branch you measured |

### Stored data model
None.
