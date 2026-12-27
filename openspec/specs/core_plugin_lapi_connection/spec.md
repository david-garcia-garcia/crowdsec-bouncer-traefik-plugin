## Purpose

`package lapi` owns the reclaim value for CrowdSec LAPI/CAPI decisions (`lapi.Client`). It does not own AppSec.

## Requirements

### Requirement: LAPI lives in package lapi
`package lapi` SHALL own the reclaim value for CrowdSec LAPI/CAPI decisions. The exported type SHALL be `Client`. The package MUST NOT import `pkg/appsec` and MUST NOT export AppSec query, envelope, or AppSec HTTP-client types. Callers SHALL import `pkg/lapi` for `Prepare`, `New`, `Open`, `Client`, `LiveLookup`, `Key`, `IdentityHex`, `SessionKey`, and usage-metrics increments.

#### Scenario: Bouncer looks up decisions on lapi
- **WHEN** `pkg/bouncer` compiles against this package
- **THEN** `lapi.Client.LiveLookup` resolves
- **AND** `AppsecQuery` is not a method on `lapi.Client`

### Requirement: LAPI named files stay job-owned
`package lapi` SHALL keep `Client` construct/close in `client.go` and SHALL place stream ticker, live lookup, LAPI/CAPI HTTP, and metrics in `client_stream.go`, `client_live.go`, `client_http.go`, and `client_metrics.go` respectively. Reclaim identity SHALL stay in `identity.go`. Stream store/delete and live decision parse SHALL stay in `client_decisions.go`. LAPI HTTP, request headers, and CAPI token SHALL live as an unexported `transport` in `client_http.go`. The Client field that holds that transport SHALL be `atomic.Value` (not `atomic.Pointer[T]`).

#### Scenario: Named LAPI files exist
- **WHEN** a developer opens `pkg/lapi/`
- **THEN** `client_stream.go`, `client_live.go`, `client_http.go`, and `client_metrics.go` exist
- **AND** `LiveLookup` is declared in `client_live.go`
- **AND** `pkg/lapi/connection_appsec.go` does not exist
- **AND** `transport` is declared in `client_http.go`

### Requirement: Stream poll enter stays at TRACE
A stream poll SHALL emit `handleStreamTicker:poll` at TRACE when it wins the in-flight CAS and SHALL emit `handleStreamCache:updated` at DEBUG after a successful LAPI fetch and apply. The enter line MUST NOT appear at DEBUG or at the default INFO level. The finish line MUST NOT appear when the plugin logger is at the default INFO level. Enter and finish lines SHALL carry `sessionKey` and a `startup` attribute (`true` when the GET uses `startup=true`). The finish line SHALL also carry applied `new` and `deleted` counts (decisions written into the store, not raw payload length), `durationMs`, and `fetches`. A busy tick SHALL emit `handleStreamTicker:skip` at WARN and MUST NOT GET stream. There is no stream lease and no `handleStreamCache:alreadyUpdated` line. Stream health transitions (`crowdsec stream became healthy` / `crowdsec stream became unhealthy`) remain INFO and are not this requirement.

#### Scenario: Successful startup poll does not DEBUG-spam the enter line
- **WHEN** stream mode polls LAPI with `startup=true` and the fetch succeeds
- **THEN** `handleStreamTicker:poll` is present at TRACE and absent at DEBUG
- **AND** `handleStreamCache:updated` is present at DEBUG
- **AND** those records include `startup=true`
- **AND** those messages are absent when the logger is at INFO

#### Scenario: Successful delta poll does not DEBUG-spam the enter line
- **WHEN** stream mode polls LAPI with `startup=false` and the fetch succeeds
- **THEN** `handleStreamTicker:poll` is present at TRACE and `handleStreamCache:updated` is present at DEBUG
- **AND** those records include `startup=false`

#### Scenario: Busy tick warns
- **WHEN** stream mode ticks while a poll is already in flight
- **THEN** `handleStreamTicker:skip` is present at WARN
- **AND** that message is present when the logger is at INFO
- **AND** the tick does not GET stream

### Requirement: LAPI HTTP transport is replaceable after Open
`Client` SHALL store LAPI HTTP+auth (including CAPI token) as `atomic.Value`. After `Open` bind, the constructor SHALL call `AdoptTransport` with that config: Store the new transport and idle-close the previous HTTP client. Concurrent replaces SHALL last-write the stored transport and idle-close the value they replaced. Remaining write-once Client scalar fields MUST NOT become mutable. `getToken` SHALL write the CAPI token on the stored transport, not on a write-once Client key field.

#### Scenario: AdoptTransport replaces HTTP without a new Client
- **WHEN** a later `New` reuses a live Client and calls `AdoptTransport` with a different TLS or HTTP timeout
- **THEN** later LAPI requests use the new HTTP client
- **AND** the previous HTTP client’s idle connections are closed
- **AND** an INFO line names the replaced transport fields

#### Scenario: Concurrent transport replace last-writes
- **WHEN** two constructors call transport replace on the same Client
- **THEN** the Client’s subsequent LAPI HTTP uses one of those transports
- **AND** the replaced HTTP client’s idle connections are closed

### Requirement: LiveLookup TTL is passed by the caller
`LiveLookup` SHALL take `defaultDecisionSeconds` from the caller. `Client` MUST NOT store `defaultDecisionTimeout`. The bouncer SHALL pass the value it copied from `config.LapiDefaultDecisionSeconds`. The parameter name SHALL stay `defaultDecisionSeconds`.

#### Scenario: Bouncer supplies live TTL
- **WHEN** a live-mode request misses cache and LAPI returns no active remediation
- **THEN** the cache write uses the TTL that bouncer passed, not a field on Client

### Requirement: Lifecycle INFO includes session key and reason
`logInfo` SHALL include the reclaim session key (`SessionKey` for stream/alone, `Key` for live/none) and a `reason` field. Existing lifecycle reasons SHALL stay `started|sleeping|waking|closed`. New INFO lines SHALL name transport replace and a live joiner whose remaining settings differ (`ignored` vs `adopted`). `reclaim_put`, `reclaim_reclaim`, and `reclaim_dispose` MUST stay DEBUG.

#### Scenario: Lifecycle line carries key and reason
- **WHEN** a Client starts
- **THEN** the INFO line includes the reclaim key and `reason=started`
- **AND** `reclaim_put` is absent at INFO

### Requirement: CAPI login stores a non-empty token after HTTP 2xx
After the CAPI `watchers/login` exchange returns HTTP 2xx, `getToken` SHALL store the login body's `token` on the stored transport when that string is non-empty. HTTP 2xx is already owned by `sendQuery`. JSON `code` MUST NOT be consulted as a success gate. When `token` is empty, `getToken` SHALL keep the existing `getToken statusCode:` error, including when JSON `code` is omitted (Go zero `0`). `Login` struct tags, expire parsing, CAPI host/route, 401 replay, and connection drain MUST NOT change.

#### Scenario: 2xx body with token and no JSON code
- **WHEN** CAPI login answers HTTP 2xx with body `{"token":"fresh","expire":"later"}` and no `code`
- **THEN** `getToken` returns nil
- **AND** the stored transport key is `fresh`

#### Scenario: 2xx body with empty token
- **WHEN** CAPI login answers HTTP 2xx with an empty `token`
- **THEN** `getToken` returns an error whose message starts with `getToken statusCode:`

#### Scenario: 2xx body with token and non-200 JSON code
- **WHEN** CAPI login answers HTTP 2xx with a non-empty `token` and a JSON `code` that is not 200
- **THEN** `getToken` stores that token on the stored transport

### Requirement: A failed CAPI login at startup does not fail New
In `alone` mode, `startStream` SHALL log a failed CAPI login at ERROR `startStream:getToken` and SHALL still start the stream poll timer; `New` MUST NOT return that error. While the stored transport has no CAPI token, each stream poll SHALL log in before its stream GET and SHALL count a failed login as a failed poll, so `lapiUpdateMaxFailure` and `bouncerLapiFailureAction` apply as for any failed poll. A token that later expires SHALL keep being renewed by the `401` replay (`core_plugin_lapi_query-round-trip`).

#### Scenario: CAPI down at startup, then back
- **WHEN** `New` runs in `alone` mode while the CAPI login fails
- **THEN** `New` returns a Client and no error
- **AND** the first poll sends no stream GET and marks the stream unhealthy (default `lapiUpdateMaxFailure`)
- **AND** once the CAPI login succeeds, a later poll stores the token, GETs the stream, and marks the stream healthy

### Requirement: LAPI request-path and background calls have their own timeouts
LAPI HTTP construct SHALL build one `http.Transport` (one connection pool, one TLS config) and two `http.Client` values over it: the request-path client with `Timeout` from `config.LapiHTTPTimeout` and the background client with `Timeout` from `config.LapiStreamTimeout`. It MUST NOT read a shared or inherited timeout. Inside `pkg/lapi` the stored fields SHALL be `httpTimeout` and `streamTimeout` (`time.Duration`, prefix dropped). Live and none lookups (`queryLiveDecisions`) SHALL use the request-path client. Stream pulls (stream and alone, including the first pull after startup), the CAPI login (`getToken`, at alone startup, on a stream poll while there is no CAPI token, and on a 401 replay) and the usage-metrics push SHALL use the background client. `AdoptTransport` MAY last-write TLS or other replaceable transport fields on the same Client when the ownership key is unchanged; its `lapi transport replaced` INFO line SHALL carry both timeouts as Go duration strings. A later `New` that changes `lapiHttpTimeout` or `lapiStreamTimeout` SHALL Open a new Client because both knobs are on the LAPI ownership key (`core_plugin_lapi_reclaim-key`).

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

### Requirement: LAPI connections are capped and all kept
The one LAPI `http.Transport` SHALL set `MaxConnsPerHost`, `MaxIdleConns`, and `MaxIdleConnsPerHost` to `lapiMaxConnections`, so at most that many connections are open at once, for request-path and background calls together, and every one of them is kept for the next call. A call that finds all of them busy SHALL wait for one within its own timeout.

#### Scenario: Bursts over the cap reuse the same connections
- **WHEN** `lapiMaxConnections` is 4 and three bursts of 32 concurrent live lookups run one after another
- **THEN** every lookup is answered
- **AND** LAPI sees at most 4 connections opened

#### Scenario: Connections change Opens a new Client and keeps the store
- **WHEN** two configs for the same middleware name differ only on `lapiMaxConnections`
- **THEN** the LAPI ownership keys differ
- **AND** `SessionHex` is equal

### Requirement: The lapiPath trailing slash is optional
In `live`, `none`, and `stream`, `lapi.Prepare` SHALL append `/` to a `LapiPath` that does not end with one, so an empty path becomes `/`. The decisions, stream, and usage-metrics URLs, `SessionHex`, and the ownership key SHALL all read that value; no URL builder or identity marshaler normalises the path again. In `alone`, `lapi.Prepare` SHALL set the path to `/` whatever `lapiPath` says.

#### Scenario: Both spellings call the same URLs
- **WHEN** `lapiPath` is `/lapi` or `/lapi/`
- **THEN** the plugin requests `/lapi/v1/decisions`, `/lapi/v1/decisions/stream`, and `/lapi/v1/usage-metrics`

#### Scenario: Empty path is the root
- **WHEN** `lapiPath` is empty
- **THEN** the plugin requests `/v1/decisions`, `/v1/decisions/stream`, and `/v1/usage-metrics`

#### Scenario: Both spellings share the identity
- **WHEN** two configs for the same middleware name differ only in `lapiPath` `/lapi` versus `/lapi/`
- **THEN** their `SessionHex` values are equal
- **AND** their ownership keys are equal

### Requirement: The constructor can wait for the first stream sync
In `stream` and `alone`, when `lapiStreamStartupWaitSeconds` is greater than `0` and the DecisionStore holds no finished sync, `lapi.Open` SHALL return only after the first of: a stream poll that succeeded, that many seconds since the Client was created, or `Close` of the Client. The deadline SHALL belong to the Client: every `Open` that gets the same Client waits for what is left of it, not for a new one. The wait MUST NOT run inside the reclaim create or wake hook. `lapiStreamStartupWaitSeconds` SHALL default to `0`, which does not wait, and MUST NOT be on the ownership key. In `live` and `none` it SHALL have no effect. While the wait is open, the poll after a failed one SHALL start 1 second later (or one interval, if shorter); afterwards the normal retry delay applies. In `alone` with a wait, `New` MUST NOT log in to CAPI itself: the first poll logs in, inside the limit.

A wait that is not shorter than `reclaimGraceSeconds` SHALL log one WARN line when it opens, because on a reload the connections of the previous configuration close after that grace.

#### Scenario: LAPI answers after a few failures
- **WHEN** `lapiStreamStartupWaitSeconds` is `30` and LAPI rejects the first two stream GETs
- **THEN** `Open` returns after the third one succeeded
- **AND** the stream is healthy and its decisions are applied

#### Scenario: LAPI never answers
- **WHEN** `lapiStreamStartupWaitSeconds` is `1` and LAPI does not answer the stream GET
- **THEN** `Open` returns a Client and no error after about 1 second

#### Scenario: Several routers share one limit
- **WHEN** two constructors open the same Client while LAPI is down
- **THEN** both return at the same deadline
- **AND** a constructor that opens it after the deadline does not wait

#### Scenario: The store already holds a sync
- **WHEN** a new Client opens over a DecisionStore whose stream already synced
- **THEN** `Open` does not wait

#### Scenario: The wait is as long as the reclaim grace
- **WHEN** `lapiStreamStartupWaitSeconds` and `reclaimGraceSeconds` are both `30`
- **THEN** one WARN line says the wait is not shorter than the grace

#### Scenario: Default does not wait
- **WHEN** `lapiStreamStartupWaitSeconds` is not set and LAPI does not answer
- **THEN** `Open` returns without waiting for the poll
