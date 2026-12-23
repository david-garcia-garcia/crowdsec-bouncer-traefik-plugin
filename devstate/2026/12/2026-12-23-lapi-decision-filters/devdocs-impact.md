# Devdocs impact
change: filter-lapi-decisions-by-origin-and-scenario

## Units
- LAPI decision filters — subsystem — `pkg/configuration/lapi_decision_filters.go`, `pkg/lapi/decision_query.go`
- LAPI reclaim key and DecisionStore identity — pattern — `core_plugin_lapi_reclaim-key`
- Opener stream scopes — pattern — `core_plugin_lapi_scope-union`
- Config validation — subsystem — `pkg/configuration/configuration.go` (`validateLapiWhenEnabled`)

## Findings
- [x] stale-usage  Config validation — `core_plugin_middleware_config-validation` did not say what the `lists:<name>` error points to (`lists`, `lapiScenariosContaining`, `bouncerOriginBasedDecisionRemap`)
- [x] stale-usage  LAPI reclaim key — `core_plugin_middleware` listed the ownership key without the decision filters
- [x] stale-usage  Opener stream scopes — `core_plugin_decisionscope` called `scopes=` the live-router union; the query and the store filter follow the opener's `lapiStreamScopes`
