# Devdocs impact
change: report-leg-states-in-verdict-header

## Units
- Remediation header and Leg state — pattern — `pkg/bouncer/remediation_header.go`, `core_plugin_middleware_bouncer` "Leg values in the verdict header"
- LAPI leg — subsystem — `pkg/bouncer/bouncer_serve_lapi.go`, `lapi.Client.StreamLoaded`
- Rate-limit leg — subsystem — `pkg/bouncer/bouncer_serve_ratelimit.go`
- AppSec leg — subsystem — `appsec.Response.FailurePassthrough`
- ModSecurity inspect — subsystem — `pkg/bouncer/bouncer_serve_modsec.go`
- Captcha routing and Widget — subsystem — solved value passed by the caller of `captcha.Client`
- Ban page — subsystem — `handleBanStatusServeHTTP`
- Instance slots — pattern — `legBinding.leg` as the header key
- Real-stack e2e — pattern — route `/leg-states`

## Findings
- [x] stale-usage  Leg state — `core_plugin_middleware` said that every leg drops its member on a client connection error; only `appsec` and `modsec` do
- [x] stale-usage  Rate-limit leg — `core_plugin_ratelimit` did not say that a take ended by a client that left is `failure`
- [x] stale-usage  LAPI leg — `core_plugin_lapi_connection` had no leg states; the other three legs have theirs in their packets
- [x] stale-usage  Stream single-flight — `core_plugin_lapi_stream-single-flight` did not name `StreamLoaded`, nor that a new Client starts healthy
- [x] stale-usage  Ban page — `core_plugin_middleware_ban-page` snippet set the formatted value directly, which drops the leg states
- [x] stale-usage  Instance slots — `core_plugin_middleware_instance-slots` did not say that `legBinding.leg` is a public header key
- [x] stale-usage  ModSecurity inspect — `core_plugin_modsecurity_inspect` did not say that a sidecar header of the same name replaces the value

No finding on `core_plugin_appsec`, `core_plugin_middleware_action-rules`, `core_plugin_middleware_captcha-routing`, `core_plugin_middleware_captcha-widget`, and `build_e2e_real`: implement updated them and they match the code. No new packet: leg states are part of the remediation header, whose packet is `core_plugin_middleware`.

Research, outside the catalog: `ext_traefik_plugins_response-header` gained the measurements of a header moved to the request, which were only in `explore.md` and the code review.
