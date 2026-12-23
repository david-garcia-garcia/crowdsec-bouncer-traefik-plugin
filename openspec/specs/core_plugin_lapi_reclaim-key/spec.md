## Purpose

How this plugin keys a reclaimed `lapi.Client`: ownership Open includes the Traefik middleware name plus the full LAPI client knob set; `SessionHex` identifies the DecisionStore (stream adds the canonical `crowdsecLapiStreamScopes` list; Redis fields only when Redis is enabled). Two middleware names MAY share one store when `SessionHex` matches. Slot names and bounce knobs stay out of the ownership key. An unreclaimed Client waits process-table `ProcessGrace` 30s. Redis keys stay prefixed with `SessionHex`, so changing an Open key never migrates cache.

## Requirements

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

### Requirement: Snapshot change while sleeping opens a new reclaim key
When no live holder remains for an ownership key and grace has not ended, a `New` with the **same** middleware name and the **same** ownership key SHALL Wake that Client. A `New` with a **different** ownership key (any listed knob change, including Redis toggle or scope list change) SHALL Open a new Client; the sleeping prior Client SHALL not receive Wake. Redis host or scope list change while sleeping SHALL NOT overlap stream pollers on the old store when the old ticker was Sleep'd.

#### Scenario: Same ownership key reload Wakes
- **WHEN** every holder for ownership key K is cancelled and a `New` with the same middleware name and K runs before grace ends
- **THEN** the same Client incarnation is returned
- **AND** stream polling resumes with `startup=false` when the store was warm

### Requirement: Duplicate stream owners same host and key warn
When two stream or alone owners use the same LAPI host and API key with distinct middleware names, both `New` calls SHALL succeed. The second Open SHALL log one WARN `crowdsec lapi stream collision` naming both middleware names and the host (not the API key). Live and none modes SHALL NOT emit this warning.

#### Scenario: Collision warn does not fail New
- **WHEN** two stream-enabled owners share host and API key
- **THEN** both routes may serve
- **AND** the WARN line appears in Traefik logs

### Requirement: Unreclaimed LAPI Client is closed after grace
When no live constructor context remains for a LAPI connection key and grace elapses with no replace, the connection SHALL stop its tickers and release idle LAPI HTTP connections (`Close`). An `lapi.Client` SHALL wait 30 seconds (process table grace `ProcessGrace`). Open SHALL pass `reclaim.Hooks` for Sleep/Wake/Close.

#### Scenario: Connection grace is the process table wait
- **WHEN** the process table grace is 30 seconds
- **AND** the last holder of an `lapi.Client` is cancelled
- **THEN** the incarnation is still sleeping after 20 milliseconds
- **AND** it is disposed after 30 seconds

### Requirement: Inherit HTTP timeout knobs stay out of LAPI store identity
`SessionHex` MUST NOT include `LapiHTTPTimeout`, `LapiStreamTimeout`, `AppsecHTTPTimeout`, or `CaptchaSiteverifyHTTPTimeout`. The LAPI ownership Open key SHALL include `LapiHTTPTimeout` and `LapiStreamTimeout` as parsed `time.Duration` values (the stored knobs), so two spellings of one duration (`2s`, `2000ms`) give the same key. AppSec and captcha timeout knobs MUST NOT enter the LAPI ownership key. Implementations MUST NOT add a second timeout hash beside `pkg/lapi/identity.go`.

#### Scenario: Timeout knobs do not change SessionHex
- **WHEN** two stream configs share LAPI URL, key, and Redis store parameters and differ only on `lapiHttpTimeout` or only on `lapiStreamTimeout`
- **THEN** `SessionHex` is the same
- **AND** the LAPI ownership keys differ

#### Scenario: Two spellings of one duration share the ownership key
- **WHEN** two configs for the same middleware name differ only in `lapiHttpTimeout` `2s` versus `2000ms`
- **THEN** the LAPI ownership keys are equal

### Requirement: Reclaim identity JSON reuses the LAPI marshalers
LAPI reclaim identity and ownership JSON SHALL be produced only by the marshalers in `pkg/lapi/identity.go` (`identity` and `ownership`). Implementations MUST NOT reconstruct that payload in `pkg/configuration` or `pkg/bouncer`. Inside those marshalers the JSON SHALL drop the redundant `lapi` prefix (`scheme`, `host`, `path`, `key`) to match AppSec, SHALL name TLS client material `tlsClientCertificate` / `tlsClientKey`, and SHALL drop public `lapi` / `crowdsec` syllables from Redis and CAPI fields (`capiScenarios`, Redis `enabled` / `host` / `readHosts` / `password` / `database`). A field-name change SHALL change the hash. A process restart SHALL build a new Client. Unmeasured in-process reclaim without restart is out of scope.

#### Scenario: Ownership hash uses identity.go only
- **WHEN** two Opens share middleware name and LAPI knobs
- **THEN** both ownership keys come from `pkg/lapi/identity.go`
- **AND** no second hash is computed in `configuration` or `bouncer`

#### Scenario: LAPI JSON matches AppSec shape
- **WHEN** the identity marshaler encodes scheme, host, path, and key
- **THEN** the JSON field names are `scheme`, `host`, `path`, and `key`
- **AND** they are not `lapiScheme` / `lapiHost` / `lapiPath` / `lapiKey`
