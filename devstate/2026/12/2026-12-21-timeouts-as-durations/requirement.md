# Requirement
IssueKey: 2026-12-21-timeouts-as-durations

Source: owner spec (`ticket/source.md`), copied in full below. Upstream origin: [maxlerebourg/crowdsec-bouncer-traefik-plugin#419](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/419) (commit d4733685, "add crowdsecAppsecTimeoutMilliseconds") and issue [maxlerebourg/crowdsec-bouncer-traefik-plugin#388](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/388).

---

# Timeouts as Go duration strings, with lower defaults and a separate LAPI stream timeout

## Upstream origin
- Upstream PR: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/419 (commit d4733685, "add crowdsecAppsecTimeoutMilliseconds")
- Upstream issue: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/388
- The delivery card MUST cite both.

## Context (verified 2026-12-20)
The fork already separates AppSec/LAPI/ModSec timeouts (`appsecHttpTimeoutSeconds`, `lapiHttpTimeoutSeconds`, `modsecHttpTimeoutSeconds`, all int seconds, min 1, default 10), so upstream's core issue is solved; what is missing is sub-second values. The fork already has one duration-string key with its parser: `rateLimitSyncRate` (`RateLimitSyncRateDuration` in `pkg/configuration/configuration.go`). LAPI uses ONE http.Client for everything (`pkg/lapi/client_http.go`: live lookups, stream pulls including startup, CAPI in alone mode, metrics), and http.Client.Timeout covers reading the whole response body.

## Owner decision (2026-12-20) - BREAKING CHANGE, old keys removed, no aliases
| Removed key | New key | Default | Covers |
| `appsecHttpTimeoutSeconds` | `appsecHttpTimeout` | `2s` | AppSec call |
| `modsecHttpTimeoutSeconds` | `modsecHttpTimeout` | `10s` | sidecar call (CRS can take seconds on large bodies; lower values ease a passthrough bypass) |
| `lapiHttpTimeoutSeconds` | `lapiHttpTimeout` | `2s` | LAPI calls on the request path (live/none lookups) |
| (new; today shares lapiHttpTimeoutSeconds) | `lapiStreamTimeout` | `60s` | stream pulls (incl. startup), CAPI downloads in alone mode, other background LAPI/CAPI calls (metrics push, CAPI login: decide in explore, proposal: background group) |
| `captchaSiteverifyHttpTimeoutSeconds` | `captchaSiteverifyHttpTimeout` | `10s` | captcha verification |
| `appsecBodyReadTimeoutSeconds` / `modsecBodyReadTimeoutSeconds` (from PR #237, if already merged) | `appsecBodyReadTimeout` / `modsecBodyReadTimeout` | `30s` | body read deadline |

- Format: Go `time.ParseDuration`. 0, negative or unparsable -> startup validation error naming the key.
- Both LAPI timeouts and every leg timeout join the shared-instance identity of their leg (as the seconds keys do today: `pkg/lapi/identity.go`, `pkg/appsec/session.go`, `pkg/modsecurity/session.go`, captcha session).
- Verify in explore whether Traefik reports or silently ignores a removed key in plugin config (e.g. `appsecHttpTimeoutSeconds: 2`). If ignored, the PR body/release notes must list every removed key with its replacement (migration table). Docs describe only the present.
- Out of scope: backoff periods and intervals (`*BackOffPeriodSecs`, `updateIntervalSeconds`, ...).
- Update docs/configuration.md, examples, e2e configs, devdocs, specs, README feature text where timeouts are mentioned.

---

## Current (code)
- Config fields (int64 seconds): `pkg/configuration/configuration.go` `AppsecHTTPTimeoutSeconds`, `LapiHTTPTimeoutSeconds`, `ModsecHTTPTimeoutSeconds`, `CaptchaSiteverifyHTTPTimeoutSeconds`, `AppsecBodyReadTimeoutSeconds`, `ModsecBodyReadTimeoutSeconds` (json keys `*Seconds`).
- Defaults: `pkg/configuration/configuration.go` `New()`: the four HTTP timeouts are 10; both body-read timeouts are `DefaultBodyReadTimeoutSeconds` (30).
- Validation: `pkg/configuration/configuration.go` `ValidateParams` `requiredInt1` map: each of the six keys "cannot be less than 1".
- Existing duration-string parser: `pkg/configuration/configuration.go` `RateLimitSyncRateDuration` (`time.ParseDuration`, error prefixed by the key name).
- LAPI HTTP: `pkg/lapi/client_http.go` `newTransport` builds one `http.Client` with `Timeout = LapiHTTPTimeoutSeconds`; every call goes through `sendQuery` (live/none lookups `pkg/lapi/client_decisions.go` `queryLiveDecisions`; stream pulls `pkg/lapi/client_stream.go` `fetchAndApplyStreamDecisions`; CAPI login `getToken`, called at alone-mode startup in `startStream`; metrics push `pkg/lapi/client_metrics.go` via `client.crowdsecQuery`). `fieldsDiffer` and the `lapi transport replaced` log carry `httpTimeoutSeconds`.
- LAPI identity: `pkg/lapi/identity.go` `HTTPTimeoutSeconds` from `LapiHTTPTimeoutSeconds`.
- AppSec: `pkg/appsec/client_http.go` (`http.Client.Timeout`, `httpTimeoutSeconds` in `fieldsDiffer`), `pkg/appsec/client.go` (`bodyReadTimeout`), identity `pkg/appsec/session.go` (`HTTPTimeoutSeconds`, `BodyReadTimeoutSeconds`).
- ModSec: `pkg/modsecurity/client.go` (`newHTTPClient(ModsecHTTPTimeoutSeconds)`, `bodyReadTimeout`, `BodyReadTimeoutSeconds()`), `pkg/modsecurity/client_http.go`, identity `pkg/modsecurity/session.go`.
- Captcha: `pkg/captcha/session.go` (`SiteverifyHTTPTimeoutSeconds` in the identity; `http.Client.Timeout`).
- Body-read timeout answer: `pkg/bouncer/bouncer_serve_waf.go` (messages name `appsecBodyReadTimeoutSeconds` / `modsecBodyReadTimeoutSeconds`; `handleBodyReadTimeoutServeHTTP` takes `timeoutSeconds int64`), callers `pkg/bouncer/bouncer_serve_appsec.go`, `pkg/bouncer/bouncer_serve_modsec.go`.
- Config echo/logging: `zzz_bouncer_logging_test.go`, `zzz_traefikemulator_test.go` (root package tests reference the keys).
- Unit tests naming the keys: `pkg/configuration/zzz_http_timeout_test.go`, `pkg/configuration/zzz_waf_body_test.go`, `pkg/configuration/zzz_configuration_test.go`, `pkg/lapi/zzz_session_test.go`, `pkg/appsec/zzz_timeout_test.go`, `pkg/appsec/zzz_session_test.go`, `pkg/modsecurity/zzz_inspect_test.go`, `pkg/bouncer/zzz_body_read_timeout_test.go`, and others (inventory in explore).
- e2e configs: `tests/e2e/real/config/docker-compose.test.yml`, `tests/e2e/real/config/dynamic/*.yml`, `tests/e2e/real/*.Tests.ps1`, `tests/e2e/real/Test-Integration.ps1`, `tests/e2e/mock/scenarios/appsec/dynamic.yml`, `.github/workflows/e2e.yml`.
- Docs: `docs/configuration.md`, `docs/failure-modes.md`, `docs/how-it-works.md`, `docs/modsecurity.md`, `docs/how-to/streaming-request-bodies.md`, `docs/how-to/verdict-in-access-logs.md`, `docs/recaptcha-enterprise.md`, `README.md` (feature bullets "Separate timeouts" and "Bodies without Content-Length").
- Devdocs/specs: `knowledge/devdocs/*` and `openspec/specs/*` (inventory in explore).
- Examples: `examples/` — no timeout key found.
- `lapiStreamTimeout`: not found (new key).
- Traefik behaviour on an unknown plugin key: not found in this tree (external; explore measures).

## Affected
- `pkg/configuration`, `pkg/lapi`, `pkg/appsec`, `pkg/modsecurity`, `pkg/captcha`, `pkg/bouncer`, root package tests.
- e2e configs (real and mock), CI workflow env, docs, README, devdocs, specs.

## Out of scope (inferred, not taken)
- Backoff periods and intervals (`*BackOffPeriodSecs`, `updateIntervalSeconds`, `lapiMetricsUpdateIntervalSeconds`, `captchaGracePeriodSeconds`, `reclaimGraceSeconds`).
- Aliases or a deprecation window for the removed keys (owner decision: none).
- Transport-level timeouts that are not config keys (dial, TLS handshake, idle).
- Redis timeouts.

## Unknowns
- Whether Traefik v3.7.19 reports or silently ignores a removed key in plugin config; whether the plugin can see unknown keys at all.
- Which LAPI calls belong to `lapiHttpTimeout` versus `lapiStreamTimeout` (spec: metrics push and CAPI login, decide in explore; proposal says background group), and how to split one `http.Client` (two clients or per-request deadlines) while keeping the leg shareable.
- Log/header fields that print the timeout as seconds (format of the new values in logs and identity JSON).
- Full inventory of every occurrence (code, tests, e2e, docs, devdocs, specs).

## Tensions
- Upstream #419 adds a millisecond integer key for AppSec only; the owner chose Go duration strings for every leg and removes the seconds keys outright (breaking).
- The owner spec says the fork already separates timeouts, so upstream #388's core ask is solved; this change adds sub-second values, lower defaults (`2s` AppSec and LAPI request path) and a separate stream timeout.
- Lower defaults change behaviour for users who never set a timeout: AppSec and LAPI request-path calls fail faster (failure action applies sooner).
