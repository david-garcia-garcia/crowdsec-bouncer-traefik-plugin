## Motivation
The plugin answers a blocked request either with its own page (ban, captcha) or by relaying the response a WAF produced. Its own pages already carry `Cache-Control: no-cache, no-store`. The two relay paths did not set any Cache-Control of their own: an AppSec envelope the bouncer relays (a `challenge` with a page, or an action it cannot render that carries a body, such as a custom `tarpit`) and a ModSec sidecar block (any sidecar 3xx or 4xx, copied with its headers and page).

When the WAF itself sends no Cache-Control, the visitor got the block page with none. A 301, 404 or 405 is heuristically cacheable under RFC 9111, so a shared cache or CDN in front of Traefik may store the block page for one visitor's request and serve it to other visitors of the same URL, who were never blocked. The CRS sidecar used in the e2e stack sends no Cache-Control on its 403, so the ModSec case is the default, not a corner.

Upstream fixed the same class of problem in https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/458 (commit c2a052eb), which marks the ban, captcha and AppSec challenge responses no-store. This fork already had no-store on every ban and on the captcha page and redirects, and it has a ModSec leg upstream does not have. What remained here were the two relay paths, with one constraint: CrowdSec marks its static challenge scripts (`fpscanner.js`, `pow-worker.js`) `public, max-age=3600`, and forcing no-store over that would make every challenged visitor download them again.

Priority: P2 — a shared cache in front of Traefik can serve one visitor's block page to others; limited to deployments with such a cache and WAF responses that carry no Cache-Control.

## Implementation
Both relays now set `Cache-Control: no-cache, no-store` as a default before they copy the WAF's headers, so the responder's own Cache-Control wins. In `handleAppsecResponseServeHTTP` the default is set just before the `user_headers` loop, which assigns per name and therefore replaces it when AppSec sends Cache-Control: the challenge scripts keep `public, max-age=3600`, the challenge page keeps CrowdSec's own no-store, and an envelope without one is relayed as `no-cache, no-store`. In `modsecurity.WriteBlock` the default is set before the existing delete-then-copy of the sidecar headers, so a sidecar Cache-Control replaces it and a block without one keeps the default. The value is exactly the one the ban and captcha writers use; no `private`, `max-age` or `Pragma` is added. The plugin's own non-ban answers (404 on an unanswered challenge path, 413, body-read timeout) are unchanged. Not breaking: no setting, default or dependency changes.

Proof: unit tests cover an unknown AppSec action with a body (exactly `no-cache, no-store`), a challenge for `fpscanner.js` whose `user_headers` carry `public, max-age=3600` (exactly that one value), a sidecar 404 without Cache-Control and a sidecar 403 with `max-age=60`; moving either default after the copy, or removing it, fails one of them. On the real stack (Traefik, CrowdSec v1.8.3 AppSec, CRS sidecar) the Pester suites check no-store on the challenge page, `public, max-age=3600` on both challenge scripts and `no-cache, no-store` on the CRS 403.

## What this changes
**Operators.** A relayed AppSec page or ModSec block page without its own Cache-Control now carries `Cache-Control: no-cache, no-store`, so a cache in front of Traefik does not store it; CrowdSec's challenge scripts stay cacheable.
**Admin users.** None.
**Developers.** `modsecurity.WriteBlock` sets `Cache-Control: no-cache, no-store` before it copies the sidecar headers, so a Cache-Control a caller put on the writer beforehand is replaced unless the sidecar sends one.
**End users.** Visitors behind a shared cache are not served a block page that was produced for another visitor's request.

## Merge readiness
Ready for review. 0 items remain.

Priority: P2 — a shared cache in front of Traefik can serve one visitor's block page to others; limited to deployments with such a cache and WAF responses that carry no Cache-Control.
Reviewed head: 4c23ce6e
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/252/checks |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-21-no-store-relay-modsec pushed | `git` |
| OpenSpec | default-no-store-on-relayed-waf-responses | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/252 | pr-host |
| CI | build cb84a920 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/252/checks | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/252/checks |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_appsec_bot-detection](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-no-store-relay-modsec/openspec/changes/archive/2026-12-21-default-no-store-on-relayed-waf-responses/proposal.md) — modified
- [core_plugin_modsecurity_inspect](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-no-store-relay-modsec/openspec/changes/archive/2026-12-21-default-no-store-on-relayed-waf-responses/proposal.md) — modified

Completed:
- [core_plugin_appsec_bot-detection](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-no-store-relay-modsec/openspec/specs/core_plugin_appsec_bot-detection/spec.md) — modified
- [core_plugin_modsecurity_inspect](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-no-store-relay-modsec/openspec/specs/core_plugin_modsecurity_inspect/spec.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-21-no-store-relay-modsec on branch 2026-12-21-no-store-relay-modsec targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/252; CI build cb84a920 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/252/checks.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Should plugin-written non-ban answers (404 on an unanswered challenge path, 413, body-read timeout) also get no-store? | additive incidental — would add headers to answers no criterion names; requirement lists them under Out of scope | assumed — not taken. A 404 is heuristically cacheable, so this is a possible follow-up for the owner, not part of this change. | explore |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-no-store-relay-modsec/devstate/staging/2026/12/2026-12-21-no-store-relay-modsec/codereview_standards.md) — 1 total, 0 pending, 0 completed, 1 skipped
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-no-store-relay-modsec/devstate/staging/2026/12/2026-12-21-no-store-relay-modsec/codereview_nitpicks.md) — 0 total, 0 pending, 0 completed
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-no-store-relay-modsec/devstate/staging/2026/12/2026-12-21-no-store-relay-modsec/codereview_spec.md) — 0 total, 0 pending, 0 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-no-store-relay-modsec/devstate/staging/2026/12/2026-12-21-no-store-relay-modsec/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-no-store-relay-modsec/devstate/staging/2026/12/2026-12-21-no-store-relay-modsec/codereview_security.md) — 0 total, 0 pending, 0 completed
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-no-store-relay-modsec/devstate/staging/2026/12/2026-12-21-no-store-relay-modsec/codereview_performance.md) — 0 total, 0 pending, 0 completed
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-no-store-relay-modsec/devstate/staging/2026/12/2026-12-21-no-store-relay-modsec/codereview_dead.md) — 0 total, 0 pending, 0 completed
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-no-store-relay-modsec/devstate/staging/2026/12/2026-12-21-no-store-relay-modsec/codereview_coverage.md) — 0 total, 0 pending, 0 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 4 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 4c23ce6eb5abb187627c4f31002ee4c71abfe29b | Card must match the branch you measured |

### Stored data model
None.
