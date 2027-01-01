# Proposal

## Why

A client that cancels before the rate-limit counter answers is treated as a Redis failure. With `rateLimitFailureAction: ban` the request is answered 403 `a=ban,r=ratelimit-failure` and counts as a CrowdSec drop, however far below its limit the client is. AppSec and ModSec already answer 499 there.

Upstream context: Traefik's own `rateLimit` has the same class of defect, traefik/traefik#14173 and traefik/traefik#13879, with traefik/traefik#14282 open for its Redis store.

## What Changes

- The rate-limit step answers HTTP 499 `a=error,r=client-disconnected` when the counter returned no verdict and the client canceled. No failure or backoff action, no drop, no backend call.
- The 250ms step deadline still applies the failure action.

## Capabilities

### Modified Capabilities

- `core_plugin_ratelimit_client`: new requirement "A client that leaves is not a rate-limit failure".

## Impact

- `pkg/bouncer/bouncer_serve_ratelimit.go`, `pkg/bouncer/zzz_rate_limit_test.go`.
- `docs/rate-limit.md`, `docs/how-to/verdict-in-access-logs.md`, the devdocs.
- The TRACE line of a disconnect reads `client disconnected before the leg answered` for every leg.
- With `passthrough`, a canceled request ends here with 499 instead of continuing to a backend call that Traefik cancels.
