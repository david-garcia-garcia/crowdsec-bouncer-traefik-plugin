# Devdocs impact
change: timeouts-as-durations

## Units
- Timeout settings as Go durations (catalog, parse, validation) — pattern — `knowledge/devdocs/core_plugin_middleware_config-validation.md`, spec `core_plugin_middleware_config-validation`
- LAPI request-path and background timeouts (one transport, two clients) — subsystem — `knowledge/devdocs/core_plugin_lapi_connection.md`, spec `core_plugin_lapi_connection`
- Leg ownership keys carrying parsed durations (AppSec, ModSec, LAPI, captcha) — pattern — `core_plugin_lapi_reclaim-key.md`, `core_plugin_middleware.md`, `core_plugin_appsec.md`, `core_plugin_modsecurity_client.md`, `core_plugin_middleware_captcha-*.md`
- WAF body-read deadline as a duration — subsystem — `knowledge/devdocs/core_plugin_wafhop_shared-request.md`, `core_plugin_modsecurity_inspect.md`

## Findings
- [x] language-gap  LAPI request-path and background timeouts — `core_plugin_lapi_connection`: the spec splits request-path and background calls, the packet had no Language term for either; added **request-path call** and **background call**
- [x] stale-usage  Binary e2e suite Traefik version — no packet (`tests/e2e/mock/README.md`): the table said `v3.7.1`, `lib/common.sh` runs `v3.7.19`; fixed and pointed at `TRAEFIK_VERSION`

Checked with no finding: no old `*TimeoutSeconds` plugin key remains outside devstate, openspec and research (README names upstream's `httpTimeoutSeconds` only to compare with the original plugin); every remaining "10 s" / "10 seconds" mention is a backoff cooldown or the `modsecHttpTimeout` / `captchaSiteverifyHttpTimeout` default, both still `10s`. The other units were already updated by implement.
