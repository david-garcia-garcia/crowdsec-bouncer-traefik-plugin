# Spec Delta

## MODIFIED Requirements

### Requirement: Stream session is LAPI URL plus bouncer key
For `stream` and `alone`, `SessionHex` SHALL continue to identify the DecisionStore from mode, LAPI scheme/host/path, API key, CAPI credentials, `lapiDefaultDecisionSeconds`, the effective `lapiRemediationFallback` only when it is not `ban`, and in stream mode the canonical sorted stream scope list (`ip`, `range`, plus `lapiStreamScopes`). Redis fields SHALL be included in `SessionHex` only when `lapiRedisEnabled` is true; when false, leftover Redis YAML MUST NOT change the store. Inside `pkg/lapi` those values SHALL use local names (`Scheme`, `Host`, `Path`, `Key`, `CapiScenarios`, Redis `Enabled` / `Host` / `ReadHosts` / `Password` / `Database`). The LAPI Client **ownership** reclaim `Open` key SHALL be derived from the Traefik middleware name plus the full LAPI client knob set: mode, scheme, host, path, key, TLS material, the parsed `lapiHttpTimeout` and `lapiStreamTimeout` durations, `lapiMaxConnections`, Redis configuration, `lapiStreamScopes`, CAPI machine id and password, `lapiUpdateIntervalSeconds`, `lapiMetricsUpdateIntervalSeconds`, `lapiUpdateMaxFailure`, `lapiCapiScenarios`, `lapiDefaultDecisionSeconds`, the effective `lapiRemediationFallback`, and the normalized decision filters (`lapiOrigins`, `lapiScenariosContaining`, `lapiScenariosNotContaining`). Instance names, `bouncerEnabled`, bounce knobs, and `bouncerDecisionScopeHeaders` MUST NOT be in the ownership key. Two middleware names with identical settings SHALL be two ownership keys and two Clients; they MAY share one DecisionStore when `SessionHex` matches. Stream `scopes=` behavior is owned by `core_plugin_lapi_scope-union`. Live/none ownership keys SHALL include middleware name plus the same client knob family applicable to live/none (including `lapiMetricsUpdateIntervalSeconds`) and `lapiUnhealthyBackOffPeriodSecs`. In `stream` and `alone` the ownership payload SHALL carry `0` for `lapiUnhealthyBackOffPeriodSecs`, so a value those modes ignore never opens a new Client. `SessionHex` MUST NOT include `lapiUnhealthyBackOffPeriodSecs`. Changing it in `live` or `none` SHALL Open a new Client with the same `SessionHex`. Changing `lapiUpdateIntervalSeconds`, `lapiMetricsUpdateIntervalSeconds`, `lapiUpdateMaxFailure`, or `lapiCapiScenarios` SHALL Open a new Client with the same `SessionHex` when other store identity fields match. Changing `lapiDefaultDecisionSeconds` SHALL Open a new Client and a new `SessionHex`/store. Changing the effective `lapiRemediationFallback` SHALL Open a new Client and a new `SessionHex`/store. An omitted, empty, or `ban` `lapiRemediationFallback` SHALL produce the same `SessionHex` as a config without the setting. In `stream`, `live` and `none`, the normalized decision filters SHALL be in both the ownership key and `SessionHex`, so changing one SHALL Open a new Client and a new `SessionHex`/store. In `alone` they MUST NOT be in either. A config whose filters are omitted, empty or blank SHALL produce the same ownership key and the same `SessionHex` as a config without these settings.

#### Scenario: Same SessionHex two middleware names both Open
- **WHEN** two stream owners use different Traefik names, the same LAPI URL and key, and the same scope list and Redis-off settings
- **THEN** both `New` calls succeed
- **AND** two LAPI Client incarnations exist
- **AND** both write the same DecisionStore

#### Scenario: DefaultDecisionSeconds change forks store
- **WHEN** a second Open for the same middleware name changes only `lapiDefaultDecisionSeconds`
- **THEN** the second Open uses a different Client key and a different SessionHex store

#### Scenario: Interval change new Client same store
- **WHEN** a second Open for the same middleware name changes only `lapiUpdateIntervalSeconds`
- **THEN** the second Open uses a different Client key
- **AND** SessionHex matches the first

#### Scenario: Remediation fallback change forks store
- **WHEN** a second Open for the same middleware name changes only `lapiRemediationFallback` from `ban` to `ignore`
- **THEN** the second Open uses a different Client key and a different SessionHex store

#### Scenario: Default remediation fallback keeps SessionHex
- **WHEN** one config omits `lapiRemediationFallback` and another sets it to `ban`, all else equal
- **THEN** both have the same SessionHex
- **AND** that SessionHex equals the hash of the session payload without a remediation fallback field

#### Scenario: Live backoff period change new Client same store
- **WHEN** a second live Open for the same middleware name changes only `lapiUnhealthyBackOffPeriodSecs`
- **THEN** the second Open uses a different Client key
- **AND** SessionHex matches the first

#### Scenario: Stream ignores the backoff period
- **WHEN** a second stream Open for the same middleware name changes only `lapiUnhealthyBackOffPeriodSecs`
- **THEN** the second Open uses the same Client key

#### Scenario: Different filters never share a store
- **WHEN** two `stream`, two `live` or two `none` configs differ only in one of the three decision filters
- **THEN** their SessionHex values differ, so they share no stored decision in memory or in Redis
- **AND** the ownership keys of one middleware name differ

#### Scenario: Equivalent filters keep both keys
- **WHEN** a second Open for the same middleware name only reorders, repeats or re-cases known origins in `lapiOrigins`
- **THEN** the ownership key and SessionHex match the first

#### Scenario: No filter keeps both keys
- **WHEN** a config has no decision filter
- **THEN** its SessionHex equals the hash of the session payload without filter fields
- **AND** its ownership key equals the hash of the ownership payload without filter fields

#### Scenario: Alone ignores the filters in both keys
- **WHEN** two `alone` configs for the same middleware name differ only in the decision filters
- **THEN** the ownership key and SessionHex are the same
