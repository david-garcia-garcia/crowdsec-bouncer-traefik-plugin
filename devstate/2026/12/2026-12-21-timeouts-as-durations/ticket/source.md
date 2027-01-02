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
