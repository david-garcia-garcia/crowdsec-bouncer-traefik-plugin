## RENAMED Requirements

- FROM: `### Requirement: LAPI transport Timeout is the effective LAPI seconds`
- TO: `### Requirement: LAPI request-path and background calls have their own timeouts`

## MODIFIED Requirements

### Requirement: LAPI request-path and background calls have their own timeouts
LAPI HTTP construct SHALL build one `http.Transport` (one connection pool, one TLS config) and two `http.Client` values over it: the request-path client with `Timeout` from `config.LapiHTTPTimeout` and the background client with `Timeout` from `config.LapiStreamTimeout`. It MUST NOT read a shared or inherited timeout. Inside `pkg/lapi` the stored fields SHALL be `httpTimeout` and `streamTimeout` (`time.Duration`, prefix dropped). Live and none lookups (`queryLiveDecisions`) SHALL use the request-path client. Stream pulls (stream and alone, including the first pull after startup), the CAPI login (`getToken`, at alone startup and on a 401 replay) and the usage-metrics push SHALL use the background client. `AdoptTransport` MAY last-write TLS or other replaceable transport fields on the same Client when the ownership key is unchanged; its `lapi transport replaced` INFO line SHALL carry both timeouts as Go duration strings. A later `New` that changes `lapiHttpTimeout` or `lapiStreamTimeout` SHALL Open a new Client because both knobs are on the LAPI ownership key (`core_plugin_lapi_reclaim-key`). Implementations MUST NOT call `EffectiveHTTPTimeoutSeconds`.

#### Scenario: LAPI timeout change Opens a new Client
- **WHEN** a live Client exists with `lapiHttpTimeout` `10s`
- **AND** a later `New` for the same middleware name, LAPI URL, and key sets `lapiHttpTimeout` to `30s`
- **THEN** the second Open returns a different Client incarnation
- **AND** the new request-path client Timeout is 30 seconds

#### Scenario: Stream timeout change Opens a new Client
- **WHEN** a stream Client exists with `lapiStreamTimeout` `60s`
- **AND** a later `New` for the same middleware name and ownership knobs sets `lapiStreamTimeout` to `120s`
- **THEN** the second Open returns a different Client incarnation
- **AND** the new background client Timeout is 120 seconds

#### Scenario: Same timeout Wake reuses the Client
- **WHEN** a live Client exists with `lapiHttpTimeout` `10s`
- **AND** a later `New` for the same middleware name and ownership knobs leaves both timeouts unchanged
- **THEN** both constructors receive the same Client
- **AND** the Client does not replace the HTTP clients for a timeout-only no-op

#### Scenario: A slow live lookup is cut at lapiHttpTimeout
- **WHEN** a none-mode Client has `lapiHttpTimeout` `200ms` and `lapiStreamTimeout` `60s`
- **AND** LAPI answers a decisions GET after 2 seconds
- **THEN** the lookup returns an error after about 200 milliseconds

#### Scenario: A slow stream pull is not cut at lapiHttpTimeout
- **WHEN** a stream Client has `lapiHttpTimeout` `200ms` and `lapiStreamTimeout` `5s`
- **AND** LAPI answers the stream GET after 1 second
- **THEN** the pull succeeds and its decisions are applied

#### Scenario: Metrics push uses the background timeout
- **WHEN** a live Client has `lapiHttpTimeout` `200ms` and `lapiStreamTimeout` `5s`
- **AND** LAPI answers the usage-metrics POST after 1 second
- **THEN** the push succeeds
