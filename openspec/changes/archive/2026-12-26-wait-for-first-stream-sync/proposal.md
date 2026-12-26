# Proposal

## Why

In `stream` and `alone` the first decision download runs in the background while Traefik applies its configuration. Until it ends, every client without a known decision passes, whatever `bouncerLapiFailureAction` says. A replica that has just started therefore serves its first requests without the CrowdSec decisions, and nothing lets an operator hold it back.

Upstream context: maxlerebourg/crowdsec-bouncer-traefik-plugin#457 (open), which bounds the wait of upstream's `streamStartupBlock`. This is a separate implementation for this repository.

## What Changes

- `lapiStreamStartupWaitSeconds` (integer, default `0`, no wait) on the middleware that connects to LAPI, for `stream` and `alone`.
- With a positive value the constructor returns once the first sync has succeeded or that time is over, counted once per LAPI connection.
- While it waits, a failed poll is retried after 1 second.
- When the time runs out the stream counts as unhealthy (except with `lapiUpdateMaxFailure: -1`) and Traefik carries on.
- Documentation of the Kubernetes readiness, startup and liveness probes that go with it.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_lapi_connection`: the constructor can wait for the first sync.
- `core_plugin_lapi_failure-action`: the end of that wait marks the stream unhealthy.

## Impact

- Code: `pkg/configuration`, `pkg/lapi`.
- Tests: unit tests and one mock e2e scenario.
- Docs: `docs/how-to/wait-for-decisions-at-startup.md`, `docs/configuration.md`, `docs/failure-modes.md`, `examples/kubernetes`.
- With the default `0`, nothing changes.

## Out of scope

- Failing the constructor when the time runs out.
- Waiting for AppSec, ModSecurity, the rate-limit Redis or the captcha provider.
- `live` and `none`.
