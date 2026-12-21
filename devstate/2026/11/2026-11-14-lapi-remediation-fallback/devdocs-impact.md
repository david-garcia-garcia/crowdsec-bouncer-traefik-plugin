# Devdocs impact
change: lapi-remediation-fallback-allow

Pin: fixedPoint `origin/master` (0beefa0a), head `ae848d5a`, 62 reviewable paths. Round 2: the change adds `allow` scenarios and tests only; the check covers the whole branch after the merge with master.

## Units
- Remediation fallback — pattern — `pkg/lapi/client_decisions.go` `ingestRemediationKind` / `deletedTypeClearsStore`; spec `core_plugin_lapi_remediation-fallback`
- LAPI reclaim key — subsystem — `pkg/lapi/identity.go`, `pkg/lapi/session.go`; spec `core_plugin_lapi_reclaim-key`
- Connection-owned LAPI settings — pattern — `docs/how-it-works.md` "What lives where", `core_plugin_middleware` ownership key list

## Findings
- [x] stale-usage  Connection-owned LAPI settings — `docs/how-it-works.md` "What lives where" listed the LAPI settings that live on the connecting middleware without `lapiRemediationFallback`
  Produced: `lapiRemediationFallback` added to the LAPI row, connecting-middleware column.
- [x] stale-usage  LAPI reclaim key — `core_plugin_middleware` Gotchas listed the LAPI ownership key knobs without the effective `lapiRemediationFallback`
  Produced: the list now names it ("when not `ban`"), matching `core_plugin_lapi_reclaim-key`.

Remediation fallback: none. `core_plugin_lapi_remediation-fallback` already says no type name is special-cased and that `allow` follows the fallback; `docs/concepts.md#decisions` and `docs/configuration.md#lapiremediationfallback` match the code at head. `core_plugin_lapi_reclaim-key` already lists the fallback next to master's `lapiHttpTimeout`, `lapiStreamTimeout` and `lapiUnhealthyBackOffPeriodSecs`.
README feature list: no change. It lists differences from the original plugin; upstream PR #447 ships a configurable fallback too, so the knob is not a fork-only feature.
