# Requirement
IssueKey: 2026-12-26-stream-startup-wait

The caller spec follows in full. The grounded sections come after it.

## Wait for the first stream sync before Traefik serves the configuration

Origin of the ask: upstream maxlerebourg/crowdsec-bouncer-traefik-plugin#457 (open), which bounds the wait of
upstream's `streamStartupBlock`. This repository has no such wait. Cite that PR in the card Motivation. This is a
separate implementation, not a cherry-pick.

### Problem
In `stream` and `alone`, the first poll runs in the background and the constructor does not wait for it. Until that
poll ends, every client without a known decision passes, whatever `bouncerLapiFailureAction` says: the stream starts
marked healthy. A Traefik replica that has just started serves its first requests without the CrowdSec decisions.

### Desired
1. A new setting, `lapiStreamStartupWaitSeconds`, on the middleware that connects to LAPI. Integer, default `0`: no
   wait, today's behavior. Negative values are a startup error.
2. Applies in `stream` and `alone`. `live` and `none` have no stream and ignore it.
3. With a positive value, the constructor returns once the first stream sync has succeeded or that time is over.
4. The limit belongs to the LAPI connection, not to each constructor call: Traefik builds the middleware once per
   router, and the calls that share a connection share one deadline.
5. While it waits, a failed poll is retried every second, not after the normal retry delay, so a LAPI that starts at
   the same time as Traefik is picked up.
6. When the time runs out Traefik carries on with its configuration and the stream counts as unhealthy, so
   `bouncerLapiFailureAction` applies to unknown clients until a sync succeeds.
7. A connection whose decision store already holds a finished sync does not wait.
8. Documentation, with instructions for the Kubernetes probes, so that a pod is not Ready while its routes are not
   there: a readiness route of the operator's own to `ping@internal`, a startup probe, and why `/ping` alone is not enough.

### Out of scope
- Making the constructor fail when the time runs out (Traefik would drop the router).
- Waiting for AppSec, ModSecurity, Redis of the rate limit, or the captcha provider.
- Any change to `live` / `none`.

## Current (code)
Paths are in the tree at `7c1ab0d6` (`origin/master`).

- The setting: not found. LAPI settings live in `pkg/configuration/configuration.go` (`LapiUpdateMaxFailure`).
- First poll in the background: `pkg/lapi/client_stream.go` `startStream` calls `startRetryPollTimer`, whose first poll runs on a `time.AfterFunc` goroutine (`pkg/lapi/poll_timer.go`).
- Stream starts healthy: `pkg/lapi/client.go` `New` sets `isCrowdsecStreamHealthy: 1`. `pkg/bouncer/bouncer_serve_lapi.go` `serveLAPI` lets a miss pass while `StreamHealthy()`.
- Retry after a failed poll: `failedPollRetry` (60 s, or one interval if shorter) in `pkg/lapi/poll_timer.go`.
- First sync done: `pkg/decisionstore/store.go` `MarkStreamReady` / `StreamReady`.
- One Client per connection key across constructor calls: `pkg/lapi/session.go` `Open`, through `reclaim.OpenWithHooks`.
- Kubernetes probe instructions: not found in `docs/`. `examples/kubernetes/` has no probe settings.

## Affected
`pkg/configuration`, `pkg/lapi`, `docs/`, `examples/kubernetes`, the LAPI connection and config-validation specs.

## Unknowns
- What Traefik's `/ping` answers while a plugin constructor blocks.
- Whether the wait can hold a lock that the poll needs.

## Tensions
- The limit is per connection, so several LAPI connections in one configuration add their waits.
- A readiness route tells that the wait ended, not that the sync succeeded.
