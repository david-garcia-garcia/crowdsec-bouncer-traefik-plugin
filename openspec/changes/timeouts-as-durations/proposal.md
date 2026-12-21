## Why

Every HTTP and body-read timeout of the plugin is an integer number of seconds with a minimum of 1, so no leg can be cut below one second, and the request-path defaults (10 seconds for AppSec and LAPI lookups) hold a request for a long time when a dependency hangs. LAPI uses one timeout for request-path lookups and for stream pulls, CAPI downloads and the metrics push, so a short value that suits a live lookup also cuts a large stream download. Upstream origin: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/419 (commit `d4733685`, "add crowdsecAppsecTimeoutMilliseconds") and issue https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/388. The fork already separates the timeouts per leg; this change adds sub-second values, lower request-path defaults and a separate LAPI background timeout.

## What Changes

- **BREAKING**: the timeout keys take Go durations (`time.ParseDuration`: `500ms`, `2s`, `1m`) and the `*Seconds` keys are removed, with no aliases.
- **BREAKING**: AppSec and LAPI request-path calls default to `2s` instead of 10 seconds, so with default settings a hanging AppSec or LAPI applies the leg's failure action after 2 seconds.
- New `lapiStreamTimeout` (default `60s`) for LAPI background calls: stream pulls (the first pull after startup included), CAPI downloads and login in alone mode, and the usage-metrics push. `lapiHttpTimeout` covers live and none lookups only.
- A value that does not parse (a bare number without a unit included), 0 or a negative value fails startup with an error naming the key.
- A removed `*Seconds` timeout key fails startup with an error naming the key and its replacement. Traefik v3.7.19 silently drops unknown plugin keys (measured), so without this check an upgraded config would fall back to the new defaults unnoticed. Other unknown keys stay ignored.
- Each leg's shared-instance identity holds the parsed durations, so `2s` and `2000ms` share an instance; both LAPI timeouts are on the LAPI Open key.

### Migration

| Removed key | New key | Default | Covers |
| --- | --- | --- | --- |
| `appsecHttpTimeoutSeconds` | `appsecHttpTimeout` | `2s` | AppSec call |
| `modsecHttpTimeoutSeconds` | `modsecHttpTimeout` | `10s` | ModSec sidecar call |
| `lapiHttpTimeoutSeconds` | `lapiHttpTimeout` | `2s` | LAPI live and none lookups (request path) |
| (new) | `lapiStreamTimeout` | `60s` | LAPI stream pulls (incl. startup), CAPI downloads and login in alone mode, usage-metrics push |
| `captchaSiteverifyHttpTimeoutSeconds` | `captchaSiteverifyHttpTimeout` | `10s` | captcha verification |
| `appsecBodyReadTimeoutSeconds` | `appsecBodyReadTimeout` | `30s` | AppSec read of a body without `Content-Length` |
| `modsecBodyReadTimeoutSeconds` | `modsecBodyReadTimeout` | `30s` | ModSec read of a body without `Content-Length` |

Write a unit: `lapiHttpTimeoutSeconds: 10` becomes `lapiHttpTimeout: 10s`. Docker labels and Kubernetes CRDs take the same strings.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_middleware_config-validation`: REMOVED "Independent HTTP timeout knobs" and "WAF body read timeouts are per leg and at least 1"; ADDED "HTTP timeouts are per-leg Go durations", "WAF body read timeouts are per leg and positive durations", "Removed timeout keys stop the router".
- `core_plugin_lapi_connection`: RENAMED and MODIFIED "LAPI request-path and background calls have their own timeouts".
- `core_plugin_lapi_reclaim-key`: MODIFIED "Stream session is LAPI URL plus bouncer key", "Inherit HTTP timeout knobs stay out of LAPI store identity" (both LAPI timeouts on the Open key, parsed).
- `core_plugin_appsec_client`: RENAMED "AppSec transport Timeout is the AppSec duration"; MODIFIED identity, LAPI-key fallback and body requirements (key names, durations).
- `core_plugin_modsecurity_client`: MODIFIED "ModSecurity is reclaimed by sidecar identity".
- `core_plugin_middleware_bouncer`: RENAMED "Captcha siteverify Timeout is the captcha duration"; MODIFIED remediation header table, body-read 400 and WARN requirements (key names; WARN attr `timeout`).
- Key-name updates only: `core_plugin_appsec_failure-action`, `core_plugin_lapi_admission-gate`, `core_plugin_middleware_captcha-assessments`, `core_plugin_middleware_captcha-eucaptcha-verify`, `core_plugin_modsecurity_inspect`, `core_plugin_wafhop_shared-request`.
- `build_e2e_pester_crowdsec-stack`: MODIFIED "Real stack covers LAPI and AppSec failure actions"; ADDED "Real stack proves a removed timeout key stops the router".

## Impact

- Code: `pkg/configuration`, `pkg/lapi` (transport split), `pkg/appsec`, `pkg/modsecurity`, `pkg/captcha`, `pkg/bouncer` (body-read answer and WARN).
- Tests: unit tests in those packages and two root-package tests; real e2e configs (`docker-compose.test.yml` labels, `config/dynamic/*.yml`, rendered configs in `instance_severance.Tests.ps1`), mock `appsec` scenario, one new real e2e case. The harness parameter `-HttpTimeoutSeconds` keeps its name (not a plugin key).
- Docs: `README.md`, `docs/configuration.md`, `docs/failure-modes.md`, `docs/how-it-works.md`, `docs/modsecurity.md`, `docs/how-to/streaming-request-bodies.md`, `docs/how-to/verdict-in-access-logs.md`, `docs/recaptcha-enterprise.md`; devdocs under `knowledge/devdocs/`.
- Operators: every config that sets a `*Seconds` timeout key must be rewritten before upgrading (the router fails otherwise); configs that set none get `2s` AppSec and LAPI request-path timeouts.
