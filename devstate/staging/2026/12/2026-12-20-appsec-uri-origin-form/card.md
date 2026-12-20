## Motivation
For every request it forwards to AppSec, the plugin set `X-Crowdsec-Appsec-Uri` to an absolute URL (`scheme://host/path?query`). It was built that way so CrowdSec would mark the `__crowdsec_challenge` cookie `Secure` under https, because CrowdSec decides that flag from the scheme of the URI it parses.

CrowdSec v1.8.3 parses that header with `url.ParseRequestURI` and treats any URI that carries a scheme as a protocol error (`malformed_uri`, "unexpected scheme"). Unless a `pre_eval` hook resolved the request first, the AppSec runner drops it: the bouncer receives a WAF block and LAPI gets an alert. So on v1.8.3 every AppSec request with an absolute URI is dropped as `malformed_uri`, benign traffic included. Measured on the real e2e stack with the plugin unchanged and only the CrowdSec image moved from `v1.8.2` to `v1.8.3`: 6 of 17 real e2e cases in `appsec.Tests.ps1` and `origin_scheme.Tests.ps1` failed with 403 instead of 200/404 (benign request, challenge page, visitor with a valid challenge cookie, 404 on an allowed challenge path, LAPI-disabled route, AppSec rate-limit budget). CrowdSec logged `protocol error malformed_uri (unexpected scheme "http"), dropping request` 59 times. The origin-scheme cases only passed because their grant hook answers before the protocol-error check.

Upstream hit and fixed the same bug: issue https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/462 and PR https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/463 ("send the AppSec URI in origin-form").

Sending a path-only URI fixes the drop but creates a second gap: CrowdSec then sees no scheme and, in its default `SameSite=Lax` mode, stops setting `Secure` on `__crowdsec_challenge`, so https visitors would get a challenge cookie that also travels over plain http. Left alone, any operator who upgrades CrowdSec to v1.8.3 has every AppSec-protected route answer 403, and a path-only fix without bouncer-side `Secure` would weaken the challenge cookie.

Priority: P1 — on the current CrowdSec release every AppSec-protected request is dropped today, so production routes serve 403 to legitimate traffic.

## Implementation
`clientrequest.New` now snapshots an origin-form request URI instead of the absolute URL: it builds a fresh `url.URL` from only `Path`, `RawPath`, and `RawQuery` of the inbound URL and stores its `RequestURI()`. That keeps a valid encoded path (`/a%2Fb`), turns an empty path into `/`, keeps `//x/y` a path, and gives the same value for HTTP/1.1 origin-form, absolute-form, and HTTP/2 targets. `OriginFormURI()` exposes it, and AppSec `Query` copies it onto `X-Crowdsec-Appsec-Uri`; `X-Crowdsec-Appsec-Host` still carries `Request.Host`. `AbsoluteURL()` had no other caller and is removed.

The `Secure` guarantee moves into the bouncer. When it relays an AppSec envelope, each `user_cookies` entry goes through `relayedAppsecCookie(entry, req.Scheme() == "https")`, which appends `; Secure` only when the client scheme is https and the entry has no `Secure` attribute. Detection reads attribute names (each `;` segment after the first, cut at `=`, trimmed, case-insensitive), so `v=Secure` or `Path=/Secure` do not count, an existing `Secure` is never doubled or removed, and nothing else in the cookie is rewritten. The scheme comes from the existing constructor-owned token that the captcha gate cookie already uses, so this holds whatever CrowdSec version answers.

The real e2e stack runs `crowdsecurity/crowdsec:v1.8.3`; the origin-scheme Pester cases now prove the bouncer-added `Secure` end to end. A research note pins the v1.8.3 source behind the parse, the drop order, and the cookie flag.

## What this changes
**Operators.** AppSec works against CrowdSec v1.8.3 with no configuration change; a CrowdSec rule that reads the host or scheme from the request URI sees a path-only URI, and the host stays on `X-Crowdsec-Appsec-Host`.
**Admin users.** None.
**Developers.** `clientrequest.Request.AbsoluteURL()` is replaced by `OriginFormURI()`, and cookies relayed from AppSec get `Secure` from the bouncer under https instead of from CrowdSec.
**End users.** Behind CrowdSec v1.8.3, benign requests and AppSec challenge pages are served instead of a 403, and under https the relayed challenge cookie carries `Secure`.

## Merge readiness
Ready for review. 1 items remain.

Priority: P1 — on the current CrowdSec release every AppSec-protected request is dropped today, so production routes serve 403 to legitimate traffic.
Reviewed head: 0e390e34
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/commit/0e390e34b8834337e1d0b1229305433c412c2905/checks |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-20-appsec-uri-origin-form pushed | `git` |
| OpenSpec | send-appsec-uri-in-origin-form | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/249 | pr-host |
| CI | build 0e390e34 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/commit/0e390e34b8834337e1d0b1229305433c412c2905/checks | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/commit/0e390e34b8834337e1d0b1229305433c412c2905/checks |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [build_e2e_pester_crowdsec-stack](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/openspec/changes/archive/2026-12-21-send-appsec-uri-in-origin-form/proposal.md) — modified
- [core_plugin_appsec_bot-detection](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/openspec/changes/archive/2026-12-21-send-appsec-uri-in-origin-form/proposal.md) — modified
- [core_plugin_appsec_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/openspec/changes/archive/2026-12-21-send-appsec-uri-in-origin-form/proposal.md) — modified
- [core_plugin_clientrequest_inbound-request](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/openspec/changes/archive/2026-12-21-send-appsec-uri-in-origin-form/proposal.md) — modified

Completed:
- [build_e2e_pester_crowdsec-stack](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/openspec/specs/build_e2e_pester_crowdsec-stack/spec.md) — modified
- [core_plugin_appsec_bot-detection](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/openspec/specs/core_plugin_appsec_bot-detection/spec.md) — modified
- [core_plugin_appsec_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/openspec/specs/core_plugin_appsec_client/spec.md) — modified
- [core_plugin_clientrequest_inbound-request](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/openspec/specs/core_plugin_clientrequest_inbound-request/spec.md) — modified


## Deviations from the ask
None.

## Follow-up issues
- [ ] [Reconcile the image pins in the Pester stack spec with the tree](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/knowledge/debt/2026-12-20-pester-stack-spec-image-pins.md) — the Pester stack spec says image tags match the examples and pins a stale Traefik tag; neither holds in the tree.


## How this fits together
Ticket 2026-12-20-appsec-uri-origin-form on branch 2026-12-20-appsec-uri-origin-form targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/249; CI build 0e390e34 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/commit/0e390e34b8834337e1d0b1229305433c412c2905/checks.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| What name and shape does the origin-form getter on `clientrequest.Request` take? | additive asked — adds one method and one snapshot field to an existing type, existing callers keep working; Owner decision 1 ("Add a method on `clientrequest.Request` for it") | assumed — `OriginFormURI() string`, stored by `New` as `(&url.URL{Path: URL.Path, RawPath: URL.RawPath, RawQuery: URL.RawQuery}).RequestURI()` (empty path gives `/`, a valid `RawPath` is kept, `//x/y` stays a path). Nil `URL` gives `/`. Not `RequestURI()`, which would shadow the embedded `*http.Request` field that `EstimatedSize` reads. Same value for HTTP/1.1 origin-form, absolute-form (`URL.Host` set), and HTTP/2 (`:path`). | explore |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/devstate/staging/2026/12/2026-12-20-appsec-uri-origin-form/codereview_standards.md) — 0 total, 0 pending, 0 completed
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/devstate/staging/2026/12/2026-12-20-appsec-uri-origin-form/codereview_nitpicks.md) — 0 total, 0 pending, 0 completed
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/devstate/staging/2026/12/2026-12-20-appsec-uri-origin-form/codereview_spec.md) — 2 total, 0 pending, 0 completed, 2 skipped
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/devstate/staging/2026/12/2026-12-20-appsec-uri-origin-form/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/devstate/staging/2026/12/2026-12-20-appsec-uri-origin-form/codereview_security.md) — 0 total, 0 pending, 0 completed
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/devstate/staging/2026/12/2026-12-20-appsec-uri-origin-form/codereview_performance.md) — 0 total, 0 pending, 0 completed
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/devstate/staging/2026/12/2026-12-20-appsec-uri-origin-form/codereview_dead.md) — 0 total, 0 pending, 0 completed
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/devstate/staging/2026/12/2026-12-20-appsec-uri-origin-form/codereview_coverage.md) — 0 total, 0 pending, 0 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 8 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 0e390e34b8834337e1d0b1229305433c412c2905 | Card must match the branch you measured |

### Stored data model
None.
