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

