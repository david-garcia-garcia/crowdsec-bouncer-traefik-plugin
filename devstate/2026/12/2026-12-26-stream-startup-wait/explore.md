# Explore

## Concepts

```
Traefik builds a configuration
  New (one call per router that uses the middleware)
   └─ lapi.Open ── reclaim.OpenWithHooks ── first call: lapi.New ── startStream ── poll timer (own goroutine)
        └─ [wait here, after OpenWithHooks returned] ◄── first successful poll, or the connection's deadline
   └─ SetAlias, Watch
Traefik swaps every route at once
```

- `Client`, `New`, `Close` — `pkg/lapi/client.go` — holds the wait and ends it on Close.
- `startStream`, `handleStreamTicker` — `pkg/lapi/client_stream.go` — opens the wait, ends it on the first success.
- `pollTimer`, `startRetryPollTimer` — `pkg/lapi/poll_timer.go` — the delay after a failed poll. `startRetryPollTimer` has 2 production callers (`startStream`, `Wake`); `startPollLoop` has 2 (`startRetryPollTimer`, `startPollTimerEvery`). Searched `pkg/`, `plugin.go`.
- `Open` — `pkg/lapi/session.go` — the one constructor path that returns the Client; 1 production caller (`plugin.go`).
- `Config`, `validateParamsRequired` — `pkg/configuration/configuration.go`.

Reproduce, with Traefik v3.8.3 on Yaegi v2 and a throwaway plugin that sleeps in `New` (a file-provider lab, not Kubernetes):

| Situation while `New` blocks | `/ping` | Routes | Own route `/ready` to `ping@internal` |
|---|---|---|---|
| Configuration arrives together with Traefik's internal one | 404 | 404 | 404 |
| Configuration arrives later | 200 | 404 | 404 |
| Reload that replaces a valid configuration | 200 | previous ones keep serving | 200 |

`New` ran once per router that uses the middleware (2 routers, 2 calls in sequence).

The first poll window itself is read from the code, not reproduced: `isCrowdsecStreamHealthy` starts at 1 and `serveLAPI` lets a miss pass while it is 1.

Outside facts: Traefik Helm chart `master` renders readiness and liveness on `/ping` by default (`deployment.readinessPath`, `deployment.livenessPath`), liveness `failureThreshold` 3 every 10 s after 2 s, and no startup probe (`startupProbe: {}`).

## Decisions

- Wait in `lapi.Open` after `OpenWithHooks` returns, so no reclaim slot is busy while waiting, and before `SetAlias`, so on a reload the previous connection stays published.
- One `sync.WaitGroup` per connection, ended by the first success, the deadline timer, or Close. No `select` in `pkg/lapi` (`Test_lapiHasNoSelectStatement`).
- The success and the deadline are settled under one lock: a deadline that fires as the sync succeeds must not leave the stream unhealthy until the next poll (2 hours in `alone`).
- In `alone` with a wait, the CAPI login runs on the poll, not in the constructor: a synchronous login can take `lapiStreamTimeout` and would escape the limit.
- Rejected: a limit per constructor call (multiplies by the number of routers); failing `New` at the deadline (Traefik drops the router); upstream's fixed `2 × httpTimeout` limit.
- Live contract: `core_plugin_lapi_connection` (startup), `core_plugin_lapi_failure-action` (deadline marks the stream unhealthy).

## Open questions

- Q: What happens at the deadline with `lapiUpdateMaxFailure: -1`, which promises never to mark the stream unhealthy?
  Rank: additive asked — new branch on the new deadline; Desired 6 names the result
  Decision: assumed — `-1` wins: the stream stays healthy and unknown clients pass, as for failed polls. Any other value marks it unhealthy at the deadline.
  By: explore
- Q: Is the setting part of the connection's ownership key?
  Rank: additive incidental — new setting, no existing key changes; not named in the requirement
  Decision: assumed — no. It only acts while a connection opens, so changing it alone must not reopen a working one.
  By: explore
- Q: Does a Kubernetes cluster deliver its configuration after Traefik's internal one?
  Rank: additive asked — documentation; Desired 8
  Decision: resolved — yes. Measured in a throwaway k3s v1.31.4 cluster with Traefik v3.8.3 (Yaegi v2) and this branch: during the wait `/ping` answered 200 while the routes and `/ready` answered 404. A pod with readiness on `/ping` was Ready about 10 s in, with no route; a pod with the documented probes became Ready only after LAPI came up, with no restart.
  By: implement
