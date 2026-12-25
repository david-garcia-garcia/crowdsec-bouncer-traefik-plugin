# Devdocs impact
change: read-waf-response-before-relay

## Units
- WAF response read and release — pattern — `pkg/wafhop/response.go`
- Unusable block page — subsystem — `pkg/modsecurity/inspect.go`

## Findings
- [x] stale-usage  WAF response — `core_plugin_wafhop_shared-request` covers the request side only
- [x] language-gap  Unusable block page — `core_plugin_modsecurity_inspect`
- [x] stale-usage  `drainResponse` — `core_plugin_lapi_query-round-trip`, `core_plugin_appsec`
