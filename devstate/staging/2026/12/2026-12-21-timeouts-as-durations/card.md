## Motivation
Upstream asked for a millisecond AppSec timeout ([maxlerebourg/crowdsec-bouncer-traefik-plugin#419](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/419), from issue [maxlerebourg/crowdsec-bouncer-traefik-plugin#388](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/388)): with one shared timeout in whole seconds, a hanging AppSec held every request for at least a second. This fork already had one timeout per leg (`appsecHttpTimeoutSeconds`, `lapiHttpTimeoutSeconds`, `modsecHttpTimeoutSeconds`, `captchaSiteverifyHttpTimeoutSeconds`, plus the two WAF body read timeouts), so upstream's core complaint was solved here; what remained was the rest of it.

Every timeout was an integer number of seconds with a minimum of 1, so no leg could be cut below one second. The request-path defaults were 10 seconds: with AppSec or LAPI hanging and default settings, each request on a `live`/`none` router or an AppSec router waited 10 seconds before its failure action applied.

LAPI used one `http.Client` for everything: live and none lookups on the request path, stream pulls (the first one after startup included), CAPI login and downloads in `alone`, and the usage-metrics push. A value short enough for a live lookup would also cut a large stream or CAPI download, so operators could not lower the lookup timeout without breaking background sync.

Upstream #419 answers with a millisecond integer key for AppSec only. This change differs: every timeout becomes a Go duration (sub-second values on every leg), the AppSec and LAPI request-path defaults drop to `2s`, and LAPI request-path lookups and background calls get separate timeouts.

Priority: P2 — operators had real latency pain on dependency hangs, with a workaround (raise or keep whole-second values) and no data loss.

## Implementation
`Config` holds the seven timeouts as strings (`appsecHttpTimeout`, `modsecHttpTimeout`, `lapiHttpTimeout`, `lapiStreamTimeout`, `captchaSiteverifyHttpTimeout`, `appsecBodyReadTimeout`, `modsecBodyReadTimeout`); the Go field names spell the keys Traefik matches, and the fields stay strings because Traefik's plugin decoder has no string-to-duration hook. One parser (trim, `time.ParseDuration`, more than 0) backs both `ValidateParams`, which fails startup with an error starting with the field name, and the per-key accessors the legs call. The `*Seconds` keys are removed with no alias and no detection: Traefik drops unknown plugin keys silently (measured on v3.7.19), by owner decision.

LAPI builds one `*http.Transport` (one pool, one TLS config) and two clients over it: live and none lookups go through the request-path client (`lapiHttpTimeout`), stream pulls, CAPI login and downloads, and the metrics push through the background client (`lapiStreamTimeout`). `sendQuery` takes the call path, and the alone-mode 401 replay keeps it. Every leg's shared-instance identity stores parsed durations, so `2s` and `2000ms` share an instance; both LAPI timeouts are on the LAPI Open key, and `fieldsDiffer` plus the `lapi transport replaced` log carry both. The body read WARN names the new keys and logs `timeout` as a duration string.

## What this changes
**Operators.** Breaking: every `*Seconds` timeout key is removed; rewrite each with a unit before upgrading (`lapiHttpTimeoutSeconds: 10` becomes `lapiHttpTimeout: 10s`; Docker labels and Kubernetes CRDs take the same strings). Traefik silently ignores the old keys, so an unmigrated config runs on the new defaults without any log line, and with defaults a hanging AppSec or LAPI lookup now applies the failure action after 2s instead of 10s.

| Removed key | New key | Default |
| --- | --- | --- |
| `appsecHttpTimeoutSeconds` | `appsecHttpTimeout` | `2s` |
| `modsecHttpTimeoutSeconds` | `modsecHttpTimeout` | `10s` |
| `lapiHttpTimeoutSeconds` | `lapiHttpTimeout` (live and none lookups) | `2s` |
| (new) | `lapiStreamTimeout` (stream pulls incl. startup, CAPI login and downloads, metrics push) | `60s` |
| `captchaSiteverifyHttpTimeoutSeconds` | `captchaSiteverifyHttpTimeout` | `10s` |
| `appsecBodyReadTimeoutSeconds` | `appsecBodyReadTimeout` | `30s` |
| `modsecBodyReadTimeoutSeconds` | `modsecBodyReadTimeout` | `30s` |

A value without a unit, `0`, or a negative value stops the middleware at startup with an error naming the key.

**Admin users.** None.

**Developers.** Timeout fields on `configuration.Config` are Go duration strings read through `configuration.<Key>Duration(cfg)`; `appsec.Client.BodyReadTimeout()` and `modsecurity.Client.BodyReadTimeout()` return a `time.Duration`.

**End users.** With default settings, a request whose AppSec or LAPI lookup hangs gets its failure action after about 2 seconds instead of 10.

## Merge readiness
Ready for review. 0 items remain.

Priority: P2 — operators had real latency pain on dependency hangs, with a workaround (raise or keep whole-second values) and no data loss.
Reviewed head: d1ea2270
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/253/checks |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-21-timeouts-as-durations pushed | `git` |
| OpenSpec | timeouts-as-durations | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/253 | pr-host |
| CI | build 73b19a2e succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/253/checks | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/253/checks |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [build_e2e_pester_crowdsec-stack](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/archive/2026-12-21-timeouts-as-durations/proposal.md) — modified
- [core_plugin_appsec_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/archive/2026-12-21-timeouts-as-durations/proposal.md) — modified
- [core_plugin_appsec_failure-action](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/archive/2026-12-21-timeouts-as-durations/proposal.md) — modified
- [core_plugin_lapi_admission-gate](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/archive/2026-12-21-timeouts-as-durations/proposal.md) — modified
- [core_plugin_lapi_connection](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/archive/2026-12-21-timeouts-as-durations/proposal.md) — modified
- [core_plugin_lapi_reclaim-key](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/archive/2026-12-21-timeouts-as-durations/proposal.md) — modified
- [core_plugin_middleware_bouncer](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/archive/2026-12-21-timeouts-as-durations/proposal.md) — modified
- [core_plugin_middleware_captcha-assessments](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/archive/2026-12-21-timeouts-as-durations/proposal.md) — modified
- [core_plugin_middleware_captcha-eucaptcha-verify](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/archive/2026-12-21-timeouts-as-durations/proposal.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/archive/2026-12-21-timeouts-as-durations/proposal.md) — modified
- [core_plugin_modsecurity_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/archive/2026-12-21-timeouts-as-durations/proposal.md) — modified
- [core_plugin_modsecurity_inspect](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/archive/2026-12-21-timeouts-as-durations/proposal.md) — modified
- [core_plugin_wafhop_shared-request](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/changes/archive/2026-12-21-timeouts-as-durations/proposal.md) — modified

Completed:
- [build_e2e_pester_crowdsec-stack](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/specs/build_e2e_pester_crowdsec-stack/spec.md) — modified
- [core_plugin_appsec_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/specs/core_plugin_appsec_client/spec.md) — modified
- [core_plugin_appsec_failure-action](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/specs/core_plugin_appsec_failure-action/spec.md) — modified
- [core_plugin_lapi_admission-gate](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/specs/core_plugin_lapi_admission-gate/spec.md) — modified
- [core_plugin_lapi_connection](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/specs/core_plugin_lapi_connection/spec.md) — modified
- [core_plugin_lapi_reclaim-key](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/specs/core_plugin_lapi_reclaim-key/spec.md) — modified
- [core_plugin_middleware_bouncer](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/specs/core_plugin_middleware_bouncer/spec.md) — modified
- [core_plugin_middleware_captcha-assessments](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/specs/core_plugin_middleware_captcha-assessments/spec.md) — modified
- [core_plugin_middleware_captcha-eucaptcha-verify](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/specs/core_plugin_middleware_captcha-eucaptcha-verify/spec.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/specs/core_plugin_middleware_config-validation/spec.md) — modified
- [core_plugin_modsecurity_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/specs/core_plugin_modsecurity_client/spec.md) — modified
- [core_plugin_modsecurity_inspect](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/specs/core_plugin_modsecurity_inspect/spec.md) — modified
- [core_plugin_wafhop_shared-request](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/openspec/specs/core_plugin_wafhop_shared-request/spec.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-21-timeouts-as-durations on branch 2026-12-21-timeouts-as-durations targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/253; CI build 73b19a2e succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/253/checks.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Two `http.Client` values over one transport, or per-request deadlines? | bounded asked — same 4 call sites; Owner table row `lapiStreamTimeout` | assumed — two clients sharing one `*http.Transport`; the leg stays one shared instance and both timeouts join its Open key. | explore |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/devstate/staging/2026/12/2026-12-21-timeouts-as-durations/codereview_standards.md) — 1 total, 0 pending, 0 completed, 1 skipped
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/devstate/staging/2026/12/2026-12-21-timeouts-as-durations/codereview_nitpicks.md) — 1 total, 0 pending, 0 completed, 1 skipped
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/devstate/staging/2026/12/2026-12-21-timeouts-as-durations/codereview_spec.md) — 0 total, 0 pending, 0 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/devstate/staging/2026/12/2026-12-21-timeouts-as-durations/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/devstate/staging/2026/12/2026-12-21-timeouts-as-durations/codereview_security.md) — 0 total, 0 pending, 0 completed
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/devstate/staging/2026/12/2026-12-21-timeouts-as-durations/codereview_performance.md) — 0 total, 0 pending, 0 completed
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/devstate/staging/2026/12/2026-12-21-timeouts-as-durations/codereview_dead.md) — 1 total, 0 pending, 0 completed, 1 skipped
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-timeouts-as-durations/devstate/staging/2026/12/2026-12-21-timeouts-as-durations/codereview_coverage.md) — 2 total, 0 pending, 1 completed, 1 skipped


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 26 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | d1ea22704fea2198207b418130f0cf869e004f4f | Card must match the branch you measured |

### Stored data model
None.
