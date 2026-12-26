# LAPI connection

## Language

**transport**:
LAPI HTTP plus the request header name and the CAPI/LAPI key. Stored on Client as `atomic.Value`.
_Avoid_: `atomic.Pointer[T]`, a write-once Client `httpClient` field, CrowdsecConnection

**request-path call**:
A LAPI call made while a request waits: a `live` or `none` lookup (`queryLiveDecisions`, `pathLive`). Uses `liveClient`, timeout `lapiHttpTimeout`.
_Avoid_: foreground call, lookup timeout

**background call**:
A LAPI or CAPI call no request waits on: stream pulls (the first one after startup included), the alone CAPI login and downloads, and the metrics push (`pathBackground`). Uses `backgroundClient`, timeout `lapiStreamTimeout`.
_Avoid_: stream call, async call, ticker call

**startup wait**:
The hold on `Open` until the first stream sync or the deadline of `lapiStreamStartupWaitSeconds` (`startupWait`, `Client.startup`; nil without one). One per Client, shared by every `Open` that gets it.
_Avoid_: startup block, stream startup (that is the `startup=true` GET)

## Overview

`package lapi` keeps construct/close in `client.go` and LAPI/CAPI HTTP in `client_http.go`. HTTP+auth lives as unexported `transport`. After `Open` bind, `AdoptTransport` last-wins TLS/timeout on the same Client. Specs: `core_plugin_lapi_connection` (concurrent `AdoptTransport` last-write). Open key: `core_plugin_lapi_reclaim-key.md`.

## How to use

- Read `LapiPath` only after `lapi.Prepare`: it appends the missing trailing `/` (empty is `/`; `alone` is always `/`). Append a route without a leading slash (`c.crowdsecPath + "v1/decisions"`) and do not normalise the path again.
- Declare `transport` in `client_http.go`. Store it on Client as `atomic.Value`. Do not use `atomic.Pointer[T]` (Yaegi v0.16).
- After `Open` bind, call `AdoptTransport(cfg)`: Store the new transport and idle-close the previous `*http.Client`. Last `New` wins.
- `newTransport` builds one `*http.Transport` (one pool, one TLS config) and two `http.Client` values over it: `liveClient` (`Timeout` = `lapiHttpTimeout`) and `backgroundClient` (`Timeout` = `lapiStreamTimeout`), and stores both parsed durations (`httpTimeout`, `streamTimeout`) so `fieldsDiffer` and the `lapi transport replaced` INFO line see either change. `sendQuery` takes a `callPath`: `liveQuery` (`queryLiveDecisions`, live and none lookups) uses `pathLive`; `crowdsecQuery` (stream pulls, alone CAPI downloads, the metrics push) and `getToken` use `pathBackground`. The alone 401 replay keeps its path. Both clients share the `lapiMaxConnections` cap, and every connection is kept (`core_plugin_appsec.md`). `closeIdle` closes the shared transport once. Do not inherit from a shared default; do not split the transport.
- Write the CAPI token on the stored transport (`getToken`). Do not keep a write-once Client key field beside it.
- Pass `defaultDecisionSeconds` into `LiveLookup`. Do not store that TTL on Client.
- After `LiveLookup`, the client-address cache key holds the `?ip=` result only. Header remediations stay on `HeaderScopeKey` via `cacheLiveScope`. Do not write the merged PreferRemediation verdict onto the IP key.
- Read a `LiveLookup` result by the remediation kind, never by the error alone: an active remediation plus a non-nil error is a decision to remediate; a non-active remediation plus `lapi.ErrGateSkip` is a gate skip, and the caller applies `bouncerLapiBackOffAction`; a non-active remediation plus any other error is a LAPI failure, and the caller applies `BouncerLapiFailureAction`. Every query the lookup makes reports that way — the client-address query and each mapped header scope.
- In `live` and `none`, the Client holds the live admission gate (`pkg/admission`, leg `lapi`, `lapiUnhealthyBackOffPeriodSecs`, nil when `0` or in `stream` / `alone`). `queryLiveDecisions` admits each GET with `context.Background()`, sends nothing on a denial (`ErrGateSkip`), and `Record`s `liveQueryHealthy(err)` before parsing. `Close` closes the gate. Every router on the Client shares it; the backoff action stays on `Bouncer`.
- Classify a live GET for the gate with `liveQueryHealthy`. Failure (spends budget): transport error, missing transport, body read error, 429, any 5xx. Success: a 2xx (a body that then fails to parse included) and any other 4xx (401 / 403 are configuration errors; the failure action still applies). An admission error (closed gate) is a failure for that request (failure action, no HTTP), not a skip.
- Only cache misses reach the gate: a live cache hit never calls `Admit`. A skip writes nothing to the cache, and a skipped header scope does not WARN per request.
- The gate logs WARN `crowdsec lapi backoff started` (`lapi.MsgBackoffStarted`) once per trip and INFO `crowdsec lapi backoff ended` (`lapi.MsgBackoffEnded`) when a probe succeeds.
- One exchange over the stored transport is `core_plugin_lapi_query-round-trip.md` (drain, `401` replay, message shape). Do not restate those rules here.
- Do not put a startup flag on the Client. A missing subscribed client uses that leg's failure action (`core_plugin_middleware.md`).
- Publish stream startup, healthy, and update-failure as `int64` fields with `atomic.LoadInt64` / `StoreInt64`. `StreamHealthy` loads. Do not use `atomic.Bool` or `atomic.Int64`. Intra-instance poll overlap is `core_plugin_lapi_stream-single-flight.md`.
- `logInfo` includes reclaim `sessionKey` (stream/alone `SessionKey`, live/none `Key`) and `reason` (`started|sleeping|waking|closed`). Name transport replace and a live joiner `adopted` at INFO. Do not log `ignored` or warn-and-wire.
- Hold a constructor for the first stream sync only through `Client.startup`, in `Open`, after `OpenWithHooks` returned: a wait inside the create or wake hook keeps the reclaim slot busy. End it with `startup.end`, and write stream health inside that call, so the success and the deadline cannot overwrite each other.
- Traefik ends the previous configuration's holders before it builds the next one, so a constructor that blocks for `reclaimGraceSeconds` lets the reclaim table close connections the previous routes still use. Keep any constructor wait below the grace.
- `streamRetryDelay` is the delay after a failed poll: `startupPollRetry` while the startup wait is open, `failedPollDelay` otherwise. `pollTimer` asks for it after each failure.
- With a startup wait in `alone`, `startStream` does not log in; the first poll does (`ensureCapiToken`), so the login counts against the limit.

## Pattern snippet

```go
replaced, err := client.AdoptTransport(cfg)
value, err := client.LiveLookup(remoteIP, scopes, defaultDecisionSeconds)
```

## Key files

- `pkg/lapi/client_http.go`
- `pkg/lapi/client.go`
- `pkg/lapi/client_live.go`
- `pkg/lapi/client_decisions.go` (`queryLiveDecisions`, `liveQueryHealthy`)
- `pkg/lapi/session.go`
- `pkg/lapi/startup_wait.go`

## Gotchas

- A failed CAPI login at startup must not fail `New`: `startStream` logs ERROR `startStream:getToken` and starts the poll timer. `ensureCapiToken` logs in before the stream GET while the transport has no token, and a failed login is a failed poll (`stream-unhealthy`, retry after `failedPollRetry`).
- After `sendQuery` returns a 2xx CAPI login body, store `login.Token` when it is non-empty. Do not require JSON `code == 200`. Official `WatcherAuthResponse` marks `code` omitempty (`ext_crowdsec_watchers_login-response`). Keep the existing `getToken statusCode:` error when the token is empty.
- A clean `?ip=` plus a remediating header writes `NoBannedValue` on the IP key. A later lookup for the same IP and a different header hits that none slot and does not inherit the first identity's ban. A header-scope query error still skips the none IP write (fail-closed).
- The IP-key TTL follows the IP query: an active `?ip=` result uses `liveCacheTTL` on that result's duration; a clean `?ip=` result uses `defaultDecisionSeconds`. Do not apply a header winner's duration to the IP key.
- Concurrent `AdoptTransport` last-writes the stored transport and idle-closes the value it replaced. No extra mutex around write-once Client scalars.
- `sessionKey` is write-once in `New` (`reclaimSessionKey`). Do not assign it after `OpenWithHooks` returns: Wake already started the stream poll timer, whose first poll runs at once and reads `sessionKey` for poll/skip logs.
- Redis host/auth/db stay on the Client Open key (`core_plugin_lapi_reclaim-key.md`). Stream intervals, CAPI scenarios, `lapiUpdateMaxFailure`, and `bouncerDecisionScopeHeaders` are not on that key (silent first-wins). Live/none `Key` keeps `LapiMetricsUpdateIntervalSeconds`. Do not call `PeekLivePrefix`.
- `reclaim_put`, `reclaim_reclaim`, and `reclaim_dispose` stay DEBUG.
