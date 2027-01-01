## Motivation
An operator who adds the plugin to a site in production, or adds one more check to it, cannot see what it would block before it blocks. A CRS rule that matches a checkout form, or a limit of 10 requests per minute on a path that a mobile app polls, is found when customers get HTTP 403 or 429.

The only trial available is a rate-limit bucket with `action: log`. It covers one check of four, and writes to the Traefik log. Traffic is analysed in the verdict header, where a request over such a bucket says nothing.

That header has a gap of its own. The states of the checks come only with `bouncerRemediationHeadersLegStates`, which is off by default. Without it, a request that passed because AppSec was down looks the same as one that AppSec allowed: neither has a header.

Left alone, operators tune on live visitors, or leave checks off.

Priority: P2 — operators have no safe trial on real traffic; the workaround covers one check only

## Implementation
Each router resolves once which steps observe. `ServeHTTP` sets the mode before each step, and every writer of a verdict asks for it before any side effect: drop count, status, header, cookie, page, captcha provider call. A step that observes keeps its verdict and reports "not written", so the request goes on as after a passthrough. Right before the application, the first kept verdict goes on the verdict header with the values of an enforced one and `m=observe` last. A later step that enforces replaces it, without `m`.

The mode belongs to the router, so two routers on one shared connection can differ. Bodies go on whole, those over `modsecBodyLimit` included.

The states of the checks are always part of the header, so their setting is removed. The bucket action `log` is removed with its log line.

## What this changes
**Operators.** Five new settings, all off by default: `bouncerObserveOnly`, `bouncerLapiObserveOnly`, `bouncerRateLimitObserveOnly`, `bouncerAppsecObserveOnly`, `bouncerModsecObserveOnly`. **BREAKING, migration:** (1) **before upgrading**, change every rate-limit bucket that has `action: log`: until it is changed, the routers that use that middleware answer 404. To try a limit, use `bouncerRateLimitObserveOnly` on the router. (2) `bouncerRemediationHeadersLegStates` is removed. Traefik ignores the key, so it can be deleted at any time. (3) With `bouncerRemediationHeadersCustomName` set, requests that pass now carry the header too, and visitors see it. A dashboard that counts the presence of the header must filter on `a`. A router that observes the rate limit sends no `X-RateLimit-*` headers, also with `rateLimitQuotaHeaders` on. Observed AppSec or ModSec events can still make CrowdSec ban a visitor.

**Admin users.** None.

**Developers.** A consumer of the verdict header reads it by key: values are longer, requests that pass have `a=pass`, and `m=observe` marks a verdict that was not applied.

**End users.** With a header name set, every response shows the verdict header, including which protections exist and which are down, unless the operator hides it.

## Merge readiness
Ready for review. 0 items remain.

Priority: P2 — operators have no safe trial on real traffic; the workaround covers one check only
Reviewed head: 8b5e73de
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/53179756890 |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2027-01-01-observe-only pushed | `git` |
| OpenSpec | observe-only-mode | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/344 | pr-host |
| CI | build 8b5e73de succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/53179756890 | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/53179756890 |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [build_e2e_pester_crowdsec-stack](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/archive/2027-01-01-observe-only-mode/proposal.md) — modified
- [core_plugin_lapi_failure-action](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/archive/2027-01-01-observe-only-mode/proposal.md) — modified
- [core_plugin_lapi_usage-metrics](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/archive/2027-01-01-observe-only-mode/proposal.md) — modified
- [core_plugin_middleware_bouncer](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/archive/2027-01-01-observe-only-mode/proposal.md) — modified
- [core_plugin_middleware_captcha-routing](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/archive/2027-01-01-observe-only-mode/proposal.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/archive/2027-01-01-observe-only-mode/proposal.md) — modified
- [core_plugin_middleware_observe-only](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/archive/2027-01-01-observe-only-mode/proposal.md) — added
- [core_plugin_modsecurity_inspect](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/archive/2027-01-01-observe-only-mode/proposal.md) — modified
- [core_plugin_ratelimit_buckets](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/archive/2027-01-01-observe-only-mode/proposal.md) — modified
- [core_plugin_ratelimit_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/changes/archive/2027-01-01-observe-only-mode/proposal.md) — modified

Completed:
- [build_e2e_pester_crowdsec-stack](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/specs/build_e2e_pester_crowdsec-stack/spec.md) — modified
- [core_plugin_lapi_failure-action](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/specs/core_plugin_lapi_failure-action/spec.md) — modified
- [core_plugin_lapi_usage-metrics](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/specs/core_plugin_lapi_usage-metrics/spec.md) — modified
- [core_plugin_middleware_bouncer](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/specs/core_plugin_middleware_bouncer/spec.md) — modified
- [core_plugin_middleware_captcha-routing](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/specs/core_plugin_middleware_captcha-routing/spec.md) — modified
- [core_plugin_middleware_captcha-widget](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/specs/core_plugin_middleware_captcha-widget/spec.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/specs/core_plugin_middleware_config-validation/spec.md) — modified
- [core_plugin_middleware_observe-only](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/specs/core_plugin_middleware_observe-only/spec.md) — added
- [core_plugin_modsecurity_inspect](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/specs/core_plugin_modsecurity_inspect/spec.md) — modified
- [core_plugin_ratelimit_buckets](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/specs/core_plugin_ratelimit_buckets/spec.md) — modified
- [core_plugin_ratelimit_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/openspec/specs/core_plugin_ratelimit_client/spec.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2027-01-01-observe-only on branch 2027-01-01-observe-only targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/344; CI build 8b5e73de succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/53179756890.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| What does the redirect of a leftover captcha form write? | additive asked — one new reason; owner decision of 2027-01-01 on captcha forms | assumed — `a=captcha,r=unchecked` and the leg states, without `m`, because the plugin did answer. Not `r=solved`: nothing was validated, and a dashboard that counts solves would count it. A later enforcing captcha still validates its own form, so the redirect happens only right before `next`, with a usable captcha, no `bypassCaptcha` rule, and a `Content-Length` (a stream is never read for the marker). | explore |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/devstate/2027/01/2027-01-01-observe-only/codereview_standards.md) — 0 total, 0 pending, 0 completed
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/devstate/2027/01/2027-01-01-observe-only/codereview_nitpicks.md) — 0 total, 0 pending, 0 completed
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/devstate/2027/01/2027-01-01-observe-only/codereview_spec.md) — 3 total, 0 pending, 3 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/devstate/2027/01/2027-01-01-observe-only/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/devstate/2027/01/2027-01-01-observe-only/codereview_security.md) — 1 total, 0 pending, 0 completed, 1 skipped
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/devstate/2027/01/2027-01-01-observe-only/codereview_performance.md) — 1 total, 0 pending, 0 completed, 1 skipped
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/devstate/2027/01/2027-01-01-observe-only/codereview_dead.md) — 0 total, 0 pending, 0 completed
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2027-01-01-observe-only/devstate/2027/01/2027-01-01-observe-only/codereview_coverage.md) — 1 total, 0 pending, 1 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 2 added / 19 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 8b5e73dea26b04b6e33bb20f743363734338e38a | Card must match the branch you measured |

### Stored data model
None.
