# Devdocs impact
change: reject-captcha-without-provider-and-normalise-lapi-path

## Units
- Captcha provider check — pattern — `pkg/configuration/configuration.go` `validateCaptcha`
- LAPI address normalisation — pattern — `pkg/lapi/client.go` `Prepare`

## Findings
- [x] stale-usage  provider allowlist — `core_plugin_middleware_captcha-enterprise-config` lists empty as accepted
- [x] stale-usage  empty provider error — `core_plugin_middleware_config-validation` does not name it
- [x] stale-usage  `LapiPath` after `Prepare` — `core_plugin_lapi_connection` does not say where the slash is settled
- [x] stale-usage  one key per LAPI address — `core_plugin_lapi_reclaim-key` does not say both spellings match
