# Delivery

## Motivation
In `stream` and `alone` the plugin downloads the decision list in the background while Traefik applies its configuration. Until that first download ends, a client without a known decision passes, whatever `bouncerLapiFailureAction` says: the stream counts as healthy until a download has failed.

A new Traefik replica therefore serves its first requests without the CrowdSec decisions. An address that CrowdSec bans gets through until the list has arrived, which can take up to `lapiStreamTimeout` (60 seconds) when LAPI is slow. When LAPI starts together with Traefik, the first download fails instead, and clean visitors are banned until the next try, 60 seconds later. Nothing lets an operator hold the replica back until it is ready.

In Kubernetes the problem is easy to miss. Traefik's `/ping` can answer 200 while no application route is loaded, so a pod with the default probes is Ready before it can serve. In a k3s cluster, such a pod was Ready after about 10 seconds with every route still answering 404.

Upstream context: [maxlerebourg/crowdsec-bouncer-traefik-plugin#457](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/457) (open) bounds the wait of upstream's `streamStartupBlock`. This is a separate implementation for this repository.

Priority: P2 — banned clients pass, or clean ones are banned, for up to a minute after each start, with no setting to prevent it

## Implementation
With `lapiStreamStartupWaitSeconds` above `0`, opening the LAPI connection returns only after the first successful download or when that time is over. Traefik swaps in a configuration as a whole, so no route is served before. On a reload the previous routes keep serving, with the decisions they have.

Traefik releases the previous connections before it builds the new ones, so the wait should stay below `reclaimGraceSeconds`; otherwise one WARN line says so.

The limit belongs to the connection. Traefik builds the middleware once per router, and all those calls share one deadline, so ten routers do not wait ten times. A connection whose decisions are already loaded does not wait.

During the wait a failed download is tried again after 1 second instead of 60. When the time runs out, the stream is marked unhealthy, `bouncerLapiFailureAction` takes over, and one WARN line says so. With `lapiUpdateMaxFailure: -1` the stream stays healthy. In `alone` the CAPI login moves into the first download, so it counts against the limit.

The new how-to page gives the Kubernetes probes: readiness and startup on a `/ready` route of the operator's own to `ping@internal`, liveness on `/ping`. Checked in a throwaway k3s cluster with this branch: the pod became Ready only once the routes answered, and the first request of a banned address got 403.

## What this changes
**Operators.** Optional `lapiStreamStartupWaitSeconds` on the middleware that connects to LAPI (default `0`, no wait); in Kubernetes, change the readiness and startup probes with it, as in `docs/how-to/wait-for-decisions-at-startup.md`.
**Admin users.** None.
**Developers.** None.
**End users.** None.
