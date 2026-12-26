# LAPI reclaim key

## Language

**Ownership key**:
The Open key for one `lapi.Client`: middleware name plus that client's knobs (mode, scheme, host, path, key, TLS, `lapiHttpTimeout` and `lapiStreamTimeout` (parsed durations), `lapiMaxConnections`, Redis, `lapiStreamScopes`, CAPI credentials, `lapiUpdateIntervalSeconds`, `lapiMetricsUpdateIntervalSeconds`, `lapiUpdateMaxFailure`, `lapiCapiScenarios`, `lapiDefaultDecisionSeconds`, `lapiUnhealthyBackOffPeriodSecs` in `live` / `none` only, `0` otherwise, the effective `lapiRemediationFallback` when not `ban`, and the decision filters in `stream` / `live` / `none` when set). Prefix `lapi:owner:`. Same middleware name and same knobs Wake. A different middleware name is a different Client.
_Avoid_: slot name as the Client key, IdentityHex as the Open suffix, Bouncer, CrowdsecConnection, AppSec host

**SessionHex**:
The DecisionStore identity hash: mode, LAPI URL+key, CAPI machine/password, `lapiDefaultDecisionSeconds`, effective `lapiRemediationFallback` only when not `ban`, the decision filters in `stream` / `live` / `none` when set, stream canonical scope list, and the Redis set only when `lapiRedisEnabled` is true. Not middleware name. Not the slot name.
_Avoid_: leftover Redis fields when Redis is off, `bouncerDecisionScopeHeaders`

## Overview

How this plugin keys a reclaimed `lapi.Client` versus the store it writes. Spec: `core_plugin_lapi_reclaim-key`. Constructor `ctx` is the reclaim holder. Stream `scopes=` is owned by `core_plugin_lapi_scope-union`. Slots: `core_plugin_middleware_instance-slots.md`.

## How to use

- Call `lapi.OwnershipKey(cfg, middlewareName)` from `Open`.
- `StoreKey` is `decisionstore:` plus `SessionHex` only.
- A knob on the ownership key that is not in SessionHex (interval, metrics, `updateMaxFailure`, CAPI scenarios) Opens a new Client and keeps the store.
- `lapiDefaultDecisionSeconds` is on both: new Client and new store.
- `lapiRemediationFallback` is on both: new Client and new store. Fill both payloads from `nonDefaultRemediationFallback` (`omitempty`): omitted, empty, and `ban` keep the SessionHex and Open key of a config without the setting, so all three share its Redis keys.
- The decision filters (`lapiOrigins`, `lapiScenariosContaining`, `lapiScenariosNotContaining`) are on both: new Client and new store. Fill both payloads from `sentDecisionFilters` (`omitempty`): no filter and blank-only filters keep both keys, equivalent spellings share them, and `alone` gets empty lists because it does not send them (`core_plugin_lapi_decision-filters.md`).
- `lapiUnhealthyBackOffPeriodSecs` is on the Open key only (`liveGatePeriodSecs`): a change in `live` / `none` opens a new Client with a closed gate and keeps the DecisionStore. In `stream` / `alone` it is `0` there, so a change does not reopen.
- `lapiStreamStartupWaitSeconds` is on neither key: it only acts while a connection opens, so a change alone keeps the Client and its store.
- `/lapi` and `/lapi/` give the same SessionHex and Open key: both read `LapiPath` after `lapi.Prepare` appended the slash.
- Redis off: leftover host/password/database/read hosts do not change SessionHex. Redis on: the whole set is in SessionHex (read hosts sorted).
- Pass `reclaim.Hooks` for Sleep/Wake/Close. An unreclaimed `lapi.Client` waits process-table grace (`reclaimGraceSeconds`, default 30).

## Pattern snippet

```go
bindKey := lapi.OwnershipKey(cfg, middlewareName)
lapiClient, err := lapi.Open(ctx, cfg, log, middlewareName, pluginVersion)
```

## Key files

- `pkg/lapi/session.go`
- `pkg/lapi/identity.go`
- `pkg/lapi/client.go`
- `pkg/lapi/decisionstore.go` (`StoreKey` / `OpenDecisionStore`)
- `pkg/decisionstore/store.go`

## Gotchas

- A setting added to either payload needs `omitempty` and an empty default, or every existing Redis key and Open key changes. `zzz_decision_filters_identity_test.go` compares both keys with payload structs that have no filter fields.
- Two stream owners with the same host and API key both succeed; log `crowdsec lapi stream collision`. Do not fail `New` with Peek exclusive-name.
- Timeout and TLS live on the ownership key. A change is a new Client, not Adopt-only.
- DecisionStore reclaim key is `decisionstore:` + `SessionHex` only (`core_plugin_decisionstore.md`).
- Isolated CrowdSec backends need a second bouncer key (or a different LAPI host) when both Open. Subscribers share by not sending a key.
