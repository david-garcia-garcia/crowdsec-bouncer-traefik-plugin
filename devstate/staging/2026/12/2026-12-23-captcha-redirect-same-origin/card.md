## Motivation
After a visitor solves a captcha, the plugin answers `302` so the browser loads the page again. A second tab that submits an already solved form gets the same kind of answer. Both copied the request URL into `Location`.

When the request path starts with two slashes, for example `//evil.example/x`, that `Location` is `//evil.example/x`, and a browser reads it as another site. A link to the protected site could then send the visitor somewhere else right after they solved the captcha.

Traefik's default settings prevent this: v2.11 and v3.8.3 were measured, and both turn `//evil.example/x` into `/evil.example/x` before the request reaches the plugin. An entry point with `sanitizePath: false` passes the path on unchanged, and only there can the defect appear. The full chain, with the plugin inside such a Traefik, was not run.

Upstream context: [maxlerebourg/crowdsec-bouncer-traefik-plugin#452](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/452) (open) fixes the same defect there, together with form-reader changes that are not part of this pull request. This is a separate implementation.

Priority: P3 — Traefik's default path cleaning already blocks it, so no current user harm is known; only entry points with `sanitizePath: false` are exposed

## Implementation
Both redirects now build `Location` in one helper, `sameOriginLocation`. It takes the path and query the plugin already keeps for AppSec (`OriginFormURI()`), which never has a scheme or a host, and reduces the leading slashes to one. AppSec still receives the path exactly as the client sent it.

The new test covers both redirects with double and triple slashes, a backslash, absolute-form targets and an ordinary path with an encoded slash and a query. The double-slash and absolute-form rows fail with the previous code.

## What this changes
**Operators.** None.
**Admin users.** None.
**Developers.** `captcha.Client.WriteSolvedRedirect` takes a `clientrequest.Request` instead of an `*http.Request`.
**End users.** After a captcha, the browser always stays on the same site.

## Merge readiness
Ready for review. 0 items remain.

Priority: P3 — Traefik's default path cleaning already blocks it, so no current user harm is known; only entry points with `sanitizePath: false` are exposed
Reviewed head: 5cf33b22
Owner decision: None.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51340530004 |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-23-captcha-redirect-same-origin pushed | `git` |
| OpenSpec | keep-captcha-redirects-on-the-same-origin | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/282 | pr-host |
| CI | build 51340530004 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51340530004 | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51340530004 |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_middleware_captcha-routing](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-captcha-redirect-same-origin/openspec/changes/archive/2026-12-23-keep-captcha-redirects-on-the-same-origin/proposal.md) — modified
- [core_plugin_middleware_captcha-widget](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-captcha-redirect-same-origin/openspec/changes/archive/2026-12-23-keep-captcha-redirects-on-the-same-origin/proposal.md) — modified

Completed:
- [core_plugin_middleware_captcha-routing](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-captcha-redirect-same-origin/openspec/specs/core_plugin_middleware_captcha-routing/spec.md) — modified
- [core_plugin_middleware_captcha-widget](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-captcha-redirect-same-origin/openspec/specs/core_plugin_middleware_captcha-widget/spec.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-23-captcha-redirect-same-origin on branch 2026-12-23-captcha-redirect-same-origin targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/282; CI build 51340530004 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51340530004.

## Explore Decisions
None.

## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-captcha-redirect-same-origin/devstate/staging/2026/12/2026-12-23-captcha-redirect-same-origin/codereview_standards.md) — 0 total, 0 pending, 0 completed
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-captcha-redirect-same-origin/devstate/staging/2026/12/2026-12-23-captcha-redirect-same-origin/codereview_nitpicks.md) — 0 total, 0 pending, 0 completed
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-captcha-redirect-same-origin/devstate/staging/2026/12/2026-12-23-captcha-redirect-same-origin/codereview_spec.md) — 0 total, 0 pending, 0 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-captcha-redirect-same-origin/devstate/staging/2026/12/2026-12-23-captcha-redirect-same-origin/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-captcha-redirect-same-origin/devstate/staging/2026/12/2026-12-23-captcha-redirect-same-origin/codereview_security.md) — 0 total, 0 pending, 0 completed
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-captcha-redirect-same-origin/devstate/staging/2026/12/2026-12-23-captcha-redirect-same-origin/codereview_performance.md) — 0 total, 0 pending, 0 completed
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-captcha-redirect-same-origin/devstate/staging/2026/12/2026-12-23-captcha-redirect-same-origin/codereview_dead.md) — 0 total, 0 pending, 0 completed
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-captcha-redirect-same-origin/devstate/staging/2026/12/2026-12-23-captcha-redirect-same-origin/codereview_coverage.md) — 0 total, 0 pending, 0 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 4 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 5cf33b22b31065c7348d2fc2fa140401c8199a23 | Card must match the branch you measured |

### Stored data model
None.
