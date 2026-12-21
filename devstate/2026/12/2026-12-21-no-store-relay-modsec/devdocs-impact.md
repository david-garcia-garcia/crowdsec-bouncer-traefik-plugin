# Devdocs impact
change: default-no-store-on-relayed-waf-responses

## Units
- AppSec envelope relay (Cache-Control default before `user_headers`) — subsystem — `pkg/bouncer/bouncer_serve_appsec_verdict.go`, spec `core_plugin_appsec_bot-detection`
- ModSec block relay (`modsecurity.WriteBlock` Cache-Control default) — subsystem — `pkg/modsecurity/inspect.go`, spec `core_plugin_modsecurity_inspect`

## Findings
- [x] stale-usage  AppSec envelope relay — `core_plugin_middleware_ban-page` How-to said the relay emits no Cache-Control and copies `user_headers` as they arrive; now states the relay's own `no-cache, no-store` default that a CrowdSec `Cache-Control` replaces
- [x] stale-usage  ModSec block relay — user doc `docs/modsecurity.md` block row listed the relayed headers without the `Cache-Control` default; row now states it

`core_plugin_appsec` and `core_plugin_modsecurity_inspect` were updated in implement (How-to and Gotchas); no Language gap: both units sit inside existing packets whose terms already cover the relay.
