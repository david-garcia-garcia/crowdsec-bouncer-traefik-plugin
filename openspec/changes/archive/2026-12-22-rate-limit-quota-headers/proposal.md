## Why

A client of a rate-limited route only learns its limit when a request is denied, from `Retry-After`. Traefik's distributed rate limit can send the quota on its responses (`responseHeaders`, default `false`). The rate limit of this plugin has no such option, although its counters already return the values.

## What Changes

- New setting `rateLimitQuotaHeaders`, boolean, default `false`, read on the middleware with `rateLimitEnabled`. When true, every response to a request that a `ratelimit` or `captcha` bucket counted carries `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Period` and `X-RateLimit-Reset`. These are the names on the Traefik Hub page of that middleware.
- With several buckets, one bucket supplies the four values: the one that answers, otherwise the one with the fewest requests left.
- `Retry-After` and `rateLimitResponseHeaders` do not change. With the setting off, no response changes.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_ratelimit_buckets`: ADDED when the quota headers are sent, which bucket supplies them, and what they mean per algorithm; MODIFIED the `ratelimit` answer, which forbids rate-limit quota headers today.
- `core_plugin_ratelimit_client`: MODIFIED the owner's policy and the ownership key, which gain the setting.
- `build_e2e_pester_crowdsec-stack`: MODIFIED the Redis rate-limit coverage, which gains the quota headers under both algorithms.

## Impact

- Code: `pkg/ratelimit`, `pkg/bouncer`, `pkg/configuration`, `plugin.go`. No new dependency, no extra Redis command, no change to `vendor/`.
- Operators: no config change is needed. Turning the setting on or off opens a new rate-limit client and keeps the counters.
- A backend that sends the same header names on a route with the setting on: the client receives two lines per name, the plugin's first.
- Out of scope: the IETF `RateLimit` and `RateLimit-Policy` fields.
