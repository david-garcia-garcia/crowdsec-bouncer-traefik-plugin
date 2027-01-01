# Proposal

## Why

When a leg (LAPI, rate limit, AppSec, ModSec) gives no verdict and its failure or backoff action is `passthrough`, the request continues without the verdict header. In the access log it looks the same as a request every check inspected and allowed. A block has the same gap: a ModSec ban does not tell that AppSec was down for that request. Several legs can fail on one request, so one reason is not enough.

## What Changes

- **New setting `bouncerRemediationHeadersLegStates`** (boolean, default `false`). With it on and `bouncerRemediationHeadersCustomName` set, every response of the router carries the header, with one member per leg the router uses: `lapi`, `ratelimit`, `appsec`, `modsec`. Each is `ok`, `blocked`, `failure`, `backoff` or `bypass`; the key is missing when the leg did not run. Example: `a=ban,r=modsec,lapi=ok,ratelimit=ok,appsec=failure,modsec=blocked`.
- **`a=pass`, without `r`,** on a request that goes on to the application.
- **Three new reasons** on the plugin's own answers that carry no header with the setting off: `body-too-large` (413), `challenge-unanswered` (404), `client-address` (502), all with `a=error`.
- **`a=unknown,r=appsec`** on a relayed AppSec answer whose action has no character the header can hold, so every value starts with `a=`.
- **No response leaves with an unfinished value.** Every exit of the router completes the header, including relayed AppSec answers that carry the same header name.
- **Off, or without a header name:** every response is what it is without the setting. Actions, gates, metrics, and existing header values do not change.
- **Documentation** of the setting, the leg values, and the measured limits: the header reaches the visitor and shows which protections exist and are down, Traefik's `headers` middleware that hides it also removes it from the access log, a setup with `traefik-swapheaders` hides it and keeps it in the log, a 103 Early Hints answer loses it, a backend that sends the same name adds a second value, and a cache or CDN may store it (not tested).

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_middleware_bouncer`: three requirements added (the setting and the value, the leg values, no unfinished value). "Structured remediation header values" gets `a=pass` and the three reasons, and its no-header rule applies with the setting off. The bouncer owns the solved value. Three other requirements get the same condition.
- `core_plugin_lapi_failure-action`, `core_plugin_ratelimit_client`, `core_plugin_modsecurity_inspect`: "no remediation header" on a passthrough applies with the setting off.
- `core_plugin_middleware_captcha-routing`, `core_plugin_middleware_captcha-widget`: the solved value is supplied by the caller.
- `core_plugin_ratelimit_buckets`: the two challenge-form values carry the leg members with the setting on.
- `build_e2e_pester_crowdsec-stack`: one route with the four legs proves healthy, failure, backoff, and a block with another leg down.

## Impact

- Code: `pkg/configuration` (one field), `pkg/bouncer` (header writer, `ServeHTTP`, the four legs, the captcha gate, the relay), `pkg/captcha` (`ServeHTTP` and `WriteSolvedRedirect` take the solved value), `pkg/appsec` (one field on `Response`), `pkg/lapi` (one read accessor).
- Tests: existing tests stay as they are, except the calls to the two captcha functions. New tests in `pkg/bouncer`, `pkg/appsec`, `pkg/captcha`, `pkg/lapi`, and one e2e context with its route.
- Docs: `docs/configuration.md`, `docs/how-to/verdict-in-access-logs.md`, `docs/failure-modes.md`, `docs/modsecurity.md`, `docs/rate-limit.md`, `docs/how-to/captcha-off-api-routes.md`, `docs/how-to/crowdsec-down.md`, `docs/middleware-architecture.md`, and seven devdocs packets.
- Cost: measured with a probe plugin on Yaegi v2, about 1.2 us per request with four legs when on, one boolean check per leg when off.
- Out of scope: new log lines or metrics for the state of a leg, a value for a leg that did not run, surviving a 103 answer, and any code for a backend or a sidecar that sends the same header name.
