# Proposal

## Why

An operator cannot try the plugin, or one of its checks, on production traffic without the risk of blocking legitimate visitors. The only trial mode today is a rate-limit bucket with `action: log`, which covers one leg and reports to the log instead of the verdict header.

## What Changes

- Five per-router booleans, default `false`: `bouncerObserveOnly` (legs and the `ban` and `captcha` action rules) and `bouncerLapiObserveOnly`, `bouncerRateLimitObserveOnly`, `bouncerAppsecObserveOnly`, `bouncerModsecObserveOnly`. What observes still runs and never answers.
- The verdict header carries an observed verdict with today's values plus `m=observe` as its last member. One new reason, `unchecked`, for the redirect of a captcha form nobody validates.
- Observed verdicts do not count as dropped in the usage metrics. One WARN at startup names what observes.
- **BREAKING**: the setting `bouncerRemediationHeadersLegStates` is removed. With a header name, every response has the leg states, and requests that pass have `a=pass`.
- **BREAKING**: the rate-limit bucket `action: log` is removed, with its INFO line. Valid actions are `ratelimit` and `captcha`.

## Capabilities

### New Capabilities

- `core_plugin_middleware_observe-only`: the settings, what an observed step does, the `m=observe` member, and what is answered in every mode.

### Modified Capabilities

- `core_plugin_middleware_bouncer`: the leg states are always in the verdict header; the vocabulary gains `r=unchecked` and `m`; no `log` bucket.
- `core_plugin_middleware_captcha-routing`, `core_plugin_modsecurity_inspect`, `core_plugin_lapi_failure-action`, `core_plugin_ratelimit_client`: header values on passing and solved requests.
- `core_plugin_ratelimit_buckets`, `core_plugin_middleware_config-validation`, `core_plugin_lapi_usage-metrics`: no `log` bucket.
- `build_e2e_pester_crowdsec-stack`: header values on passing requests, and coverage of the observe mode.

## Impact

- Code: `pkg/bouncer` (all four writers, `ServeHTTP`, the header), `pkg/configuration`, `pkg/ratelimit`, `pkg/captcha` (an exported redirect with no cookie), `pkg/modsecurity` (closing a block that is not written). `pkg/wafhop`, `pkg/appsec`, `pkg/lapi` and `pkg/ip` do not change.
- Dashboards that read the header by key keep working. A consumer that compares the whole value, or takes a missing header as "passed", must change.
- A visitor sees the header on every response when a header name is set, including which protections exist and which are down.
- No new dependency.

### Migration note (PR and release notes only)

- Remove `bouncerRemediationHeadersLegStates`. A configuration that keeps it starts: Traefik drops a key the plugin does not know without an error or a log line (measured with this key on Traefik v3.8.3, Yaegi v1 and v2, `knowledge/research/ext_traefik_plugins_config-decode`). Its value has no effect: with a header name the states are on, also with `false`.
- With a header name set, requests that pass now carry the header. To keep it in the access log and hide it from visitors, use `traefik-swapheaders` (`docs/how-to/verdict-in-access-logs.md`).
- A bucket with `action: log` stops the middleware from starting. Use `bouncerRateLimitObserveOnly` on the router to try a policy.
