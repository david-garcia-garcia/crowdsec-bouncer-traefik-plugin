## Motivation
Upstream origin: [maxlerebourg/crowdsec-bouncer-traefik-plugin#456](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/456) (commit `e9af3207`, "drop client X-Crowdsec-Appsec-* headers before querying AppSec").

The AppSec forward request is built by copying every end-to-end client header, then setting the plugin's own `X-Crowdsec-Appsec-Api-Key`, `-Ip`, `-Verb`, `-Host`, `-Uri` and `-User-Agent`. Any other name in the `X-Crowdsec-Appsec-` namespace went through untouched. CrowdSec v1.8.3 reads `X-Crowdsec-Appsec-Transaction-Id`, unchecked, as the Coraza transaction id, the `request_uuid` of its AppSec logs and events, and the CRS `UNIQUE_ID`. A client could therefore send `X-Crowdsec-Appsec-Transaction-Id: <anything>` and choose, or reuse another visitor's, AppSec request id; with CRS sampling below 100 % the same value also decides whether CRS inspects the request. A client `X-Crowdsec-Appsec-Http-Version` also reached AppSec whenever the inbound `ProtoMajor` was 0, because the plugin sets that header only for a known version.

On the same routers, the backend (and ModSec) received those client headers as well, so a header AppSec never saw under the client's value could still steer anything behind Traefik that trusts the CrowdSec namespace.

Separately, the id the plugin already shows on the ban page (`bouncerTraceHeadersCustomName`, `{{ .TraceID }}`) had no link to CrowdSec: a visitor's support ticket carrying that id could not be matched to the AppSec log lines and events of the request that was blocked, because CrowdSec generated an unrelated `request_uuid`.

How this differs from upstream #456: upstream drops the namespace only from the request sent to AppSec. Here, on a router with AppSec, the namespace is also stripped from the request forwarded to the backend; header settings named inside that namespace are rejected at startup on such routers; and the sanitized trace id is forwarded as the AppSec transaction id, so the ban-page id equals CrowdSec's `request_uuid`.

Priority: P2 — a client can spoof the AppSec request id and log correlation today, with limited blast radius (no verdict bypass at the CRS default of 100 % sampling).

## Implementation
One namespace rule with one owner: `configuration.AppsecHeaderPrefix` and `configuration.IsAppsecHeaderName` (case-insensitive prefix match on the stored map key, so a non-canonical key is caught). `appsec.DropClientAppsecHeaders` collects every matching key, then deletes them. It runs in two places: inside `newAppsecForwardRequest`, right after the end-to-end copy and before the plugin's own Sets, so `Query` never forwards a client value in the namespace whoever calls it; and at the top of `Bouncer.ServeHTTP` on a router that subscribes to AppSec, right after the `bouncerEnabled` check and before IP resolution, the trusted-client bypass, action rules and every leg, so every path to `next` (allow, bypass, trusted, gate skip, failure action passthrough, captcha) sees the stripped request.

`appsec.Policy` gains `TransactionID`, an already sanitized value; `Query` sets `X-Crowdsec-Appsec-Transaction-Id` to it only when non-empty, after the strip. The bouncer derives it from one helper, `(*Bouncer).traceID`, which returns the first value of `bouncerTraceHeadersCustomName` when it passes the existing `^[A-Za-z0-9_.:-]{1,200}$` sanitizer, else empty. The ban page uses the same helper, so `{{ .TraceID }}` and the AppSec transaction id are always the same value. The id travels per request, so the shared AppSec connection identity does not change.

`ValidateParams` adds `validateAppsecHeaderNames`: when `bouncerEnabled` and (`appsecEnabled` or `appsecInstanceName`), it rejects `bouncerTraceHeadersCustomName`, `bouncerForwardedHeadersCustomName`, a `bouncerDecisionScopeHeaders` header, or a `bouncerActionRules` `headers` key in the namespace, naming the setting. It runs before any leg opens, and never on a router without AppSec.

Proof: unit tests in `pkg/appsec`, `pkg/bouncer`, `pkg/configuration` and the root package (nil handler before any leg opens), plus a real e2e router where CrowdSec logs `request_uuid=<trace value>`, a client transaction id and an invalid trace value never become a `request_uuid`, and whoami receives no `X-Crowdsec-Appsec-*` header.

## What this changes
**Operators.** Not breaking for documented use, with three behaviour changes on routers that run AppSec: the backend (and ModSec) no longer receives client `X-Crowdsec-Appsec-*` headers; startup fails, naming the key, when `bouncerTraceHeadersCustomName`, `bouncerForwardedHeadersCustomName`, a `bouncerDecisionScopeHeaders` header or a `bouncerActionRules` `headers` key is named inside that namespace (rename the header); and with `bouncerTraceHeadersCustomName` set, its sanitized value becomes CrowdSec's AppSec `request_uuid`, so that header must be set by a trusted proxy or CDN. The namespace is CrowdSec's AppSec control protocol, no documented setup sends it from clients, and routers without AppSec are unchanged, hence not breaking.
**Admin users.** None.
**Developers.** `appsec.Policy.TransactionID` must be an already sanitized id (empty sends none), and `Query` never forwards a client header in the `X-Crowdsec-Appsec-` namespace.
**End users.** The request id on the ban page now matches the `request_uuid` in CrowdSec AppSec logs, so support can trace a blocked request from that id.

## Merge readiness
Ready for review. 0 items remain.

Priority: P2 — a client can spoof the AppSec request id and log correlation today, with limited blast radius (no verdict bypass at the CRS default of 100 % sampling).
Reviewed head: 73653750
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/251/checks |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-21-appsec-client-headers-trace-id pushed | `git` |
| OpenSpec | drop-appsec-client-headers-and-forward-trace-id | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/251 | pr-host |
| CI | build 3ac28cbc succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/251/checks | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/251/checks |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_appsec_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/openspec/changes/archive/2026-12-21-drop-appsec-client-headers-and-forward-trace-id/proposal.md) — modified
- [core_plugin_middleware_bouncer](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/openspec/changes/archive/2026-12-21-drop-appsec-client-headers-and-forward-trace-id/proposal.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/openspec/changes/archive/2026-12-21-drop-appsec-client-headers-and-forward-trace-id/proposal.md) — modified

Completed:
- [core_plugin_appsec_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/openspec/specs/core_plugin_appsec_client/spec.md) — modified
- [core_plugin_middleware_bouncer](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/openspec/specs/core_plugin_middleware_bouncer/spec.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/openspec/specs/core_plugin_middleware_config-validation/spec.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-21-appsec-client-headers-trace-id on branch 2026-12-21-appsec-client-headers-trace-id targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/251; CI build 3ac28cbc succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/251/checks.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Should the docs warning also mention CRS sampling? | additive asked — one sentence in docs this change writes; requirement "Owner decision 3" names the trusted-proxy warning | assumed — yes, one sentence: when CRS sampling is below 100 %, whoever picks the transaction id also picks whether CRS inspects the request (CRS rule 901410 hashes `UNIQUE_ID`). This is one more reason the header must come from a trusted proxy or CDN. | explore |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/devstate/staging/2026/12/2026-12-21-appsec-client-headers-trace-id/codereview_standards.md) — 0 total, 0 pending, 0 completed
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/devstate/staging/2026/12/2026-12-21-appsec-client-headers-trace-id/codereview_nitpicks.md) — 1 total, 0 pending, 0 completed, 1 skipped
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/devstate/staging/2026/12/2026-12-21-appsec-client-headers-trace-id/codereview_spec.md) — 1 total, 0 pending, 1 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/devstate/staging/2026/12/2026-12-21-appsec-client-headers-trace-id/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/devstate/staging/2026/12/2026-12-21-appsec-client-headers-trace-id/codereview_security.md) — 0 total, 0 pending, 0 completed
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/devstate/staging/2026/12/2026-12-21-appsec-client-headers-trace-id/codereview_performance.md) — 0 total, 0 pending, 0 completed
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/devstate/staging/2026/12/2026-12-21-appsec-client-headers-trace-id/codereview_dead.md) — 0 total, 0 pending, 0 completed
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-appsec-client-headers-trace-id/devstate/staging/2026/12/2026-12-21-appsec-client-headers-trace-id/codereview_coverage.md) — 0 total, 0 pending, 0 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 6 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 736537508c23d2b2f4704c68de1aa6acf779fd50 | Card must match the branch you measured |

### Stored data model
None.
