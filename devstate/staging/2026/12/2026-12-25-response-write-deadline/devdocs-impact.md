# Devdocs impact
change: bound-own-response-writes

## Units
- Own responses — subsystem — `pkg/answerwriter`
- Middleware New — subsystem — `pkg/bouncer/bouncer.go`
- Config validation — subsystem — `pkg/configuration/configuration.go`

## Findings
- [x] missing-packet  Own responses — no packet; `core_plugin_middleware_own-responses` added
- [x] stale-usage  Middleware New — `core_plugin_middleware` did not name the writer a step must use
- [x] stale-usage  Config validation — `core_plugin_middleware_config-validation` counted seven timeouts
- [x] stale-usage  AppSec, ModSec inspect, Shared request — the packets built the response controller with `http.NewResponseController(rw)`
