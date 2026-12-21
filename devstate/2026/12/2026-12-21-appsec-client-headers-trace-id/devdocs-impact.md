# Devdocs impact
change: drop-appsec-client-headers-and-forward-trace-id

## Units
- AppSec header namespace strip — pattern — `pkg/appsec/query.go` (`DropClientAppsecHeaders`), `pkg/bouncer/bouncer.go` (`ServeHTTP`), `pkg/configuration/appsec_header_namespace.go`
- AppSec transaction id — subsystem — `pkg/appsec/query.go` (`Policy.TransactionID`), `pkg/bouncer/trustedtraceid.go` (`traceID`)
- Startup check for namespaced header settings — subsystem — `pkg/configuration/appsec_header_namespace.go` (`validateAppsecHeaderNames`)

## Findings
- [x] language-gap  AppSec header namespace — `core_plugin_appsec` has How-to and Gotcha, no Language term
- [x] language-gap  AppSec transaction id — `core_plugin_appsec` has How-to, no Language term
- [x] stale-usage  ServeHTTP order — `core_plugin_middleware` How-to lists the request steps without the namespace strip before `GetRemoteIP`
- [x] stale-usage  Rate-limit bucket header reads — `core_plugin_ratelimit` key-part owners do not say a `header` part sees the namespace absent on a router with AppSec
- [x] stale-usage  Operator docs — `docs/configuration.md` `rateLimitBuckets` (codereview spec finding 1, conductor decision): add that on a router with AppSec those headers are removed before buckets read headers

Already current from implement: `core_plugin_appsec` (How-to, snippet, Gotcha), `core_plugin_middleware_ban-page` (trace id owner, Key files), `core_plugin_middleware_config-validation` (startup check, Key files). Index entries in `index_core_plugin.md` still describe those packets correctly; no new packet.
