# Explore

## Concepts

Units this change would touch:

- `Status`, `pkg/ratelimit/counter.go`: what one counted hit returned. Holds only `Allowed` and `RetryAfter`.
- `slidingWindowCounter.Take`, `tokenBucketCounter.Take`, `pkg/ratelimit/sliding_window_counter.go` and `token_bucket_counter.go`: map the library status and drop `Limit`, `Remaining`, `Period`, `Reset`.
- `(*BucketSet).Charge` and `Verdict`, `pkg/ratelimit/charge.go`: the walk, and the only place that rounds `RetryAfter`.
- `Policy`, `pkg/ratelimit/client.go`: what subscribers answer with. The whole struct is in `OwnershipKey`.
- `serveRateLimit`, `pkg/bouncer/bouncer_serve_ratelimit.go`: reads the verdict and writes the answer.
- `Config`, `pkg/configuration/configuration.go`, and `rateLimitSettings`, `plugin.go`: the setting and its copy to `Policy`.

```
Config.RateLimitQuotaHeaders -> rateLimitSettings -> Policy.QuotaHeaders (owner, ownership key)
library Status -> adapter -> ratelimit.Status -> Charge picks one bucket, rounds -> Verdict.Quota
serveRateLimit: Err? -> no headers, failure action
                else  -> write 4 headers once -> ratelimit answer | captcha answer | AppSec -> ModSec -> next
```

Call sites (searched `pkg/` and the root `*.go`, without `vendor/`):

- `ratelimit.Policy` literals: 8 (`plugin.go` 1, tests 7), all with named fields, so a new field breaks none.
- `ratelimit.Status` literals with fields: 7 (adapters 2, test fakes 5), all named.
- `Charge` production caller: 1 (`serveRateLimit`).
- "No `RateLimit-*` headers" sentences to change: `docs/rate-limit.md` "Limits of this version" and `openspec/specs/core_plugin_ratelimit_buckets/spec.md` requirement "A ratelimit bucket answers with the rate-limit status and Retry-After".

Reproduce: not reproduced at runtime. No code outside `vendor/` writes an `X-RateLimit-*` or `RateLimit-*` header, so no answer can carry one.

Measured in this phase:

- Backend that sends the same names: the client gets two lines, the plugin's first, on Traefik v3.7.19, v3.8.3 and v3.8.3 with `--experimental.fastproxy`.
- Cost of filling the values and setting four headers under Yaegi v0.16.1 (isolated benchmark, compiled `httptest` writer): about 4.5 µs with the headers, 0.5 µs without. Go 1.25.6, one desktop CPU.
- Rounding a token bucket's Period up to seconds: 0 wrong results in 21,000 combinations of `requests` 1 to 1000, 7 windows, `burst` 1 to 3 times `requests`.

Outside facts used: `ext_traefik_proxy_response-header-merge`, `ext_traefik_ratelimit_response-headers` (both written in this phase), `ext_traefik_plugins_body-read-deadline` (plugin writer wrapping), vendored `windowcounter/status.go` and `tokenbucket/status.go` v1.0.12.

Overlap: open PR #233 (`2026-11-23-ratelimit-redis-outage-signal`) edits `Policy`, `Settings`, `Client`, `serveRateLimit`, `rateLimitSettings`, the configuration, the rate-limit docs, devdoc, client spec, `rate-limit.yml` and `rate_limit.Tests.ps1`. It adds `BackOffAction` next to where this change adds its field, and a gate-skip branch before the `Err` branch. It does not touch `counter.go`, `charge.go`, the adapters or the buckets spec. Expected: text conflicts only. This change does not build on it. A gate skip reaches the bouncer as `Verdict.Err`, so it carries no quota headers under the rule below.

## Decisions

- Values travel in the types that exist: `Status` gains the four values, `Charge` selects one bucket and rounds, `Verdict` carries the result.
- One write point: `serveRateLimit`, after the `Err` branch and before any answer, when `Policy.QuotaHeaders` is true and a bucket supplied values.
- One rule: every response to a counted request carries the headers, whatever answers it later. Nothing removes them.
- Values: the bucket that answers; without one, the `ratelimit` or `captcha` bucket with the lowest `Remaining`, first in list order on a tie.
- Limit, Remaining, Period and Reset are the library's values for both algorithms; Period and Reset are whole seconds rounded up.
- `Retry-After` and `rateLimitResponseHeaders` do not change.
- Live contract: modify `core_plugin_ratelimit_buckets` (the requirement above) and `core_plugin_ratelimit_client` (policy settings and ownership key).

Rejected:

- A response-writer wrapper that replaces the backend's headers: it would sit on every allowed response, streams and upgrades included, to handle a backend that also limits on a route where the operator switched the headers on.
- Removing the headers before AppSec, ModSecurity or the captcha page: extra code to hide values that are true, because the request was counted.
- Lowest share of the limit: with 5 of 1000 left in one bucket and 3 of 5 in another, the share picks the first, but the client is stopped after 3 more requests. Every matching bucket takes one per request, so the lowest `Remaining` is the bucket that stops it first.
- `requests` and `window` for the token bucket: with `requests: 10` and `burst: 30` the client would read `Remaining: 29` of `Limit: 10`.
- Raising Reset to `Retry-After` on a deny: Reset would mean one thing on 200 and another on 429.
- Reusing `rateLimitResponseHeaders`: its default is true, so every install would start to send the headers.

## Open questions

- Q: Which header names: Traefik's `X-RateLimit-*`, or the `RateLimit-*` the owner wrote?
  Rank: additive asked — new response headers, no existing caller; Desired "send rate-limit quota headers ... following the model of Traefik's distributed rate limit"
  Decision: assumed — `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Period`, `X-RateLimit-Reset`, the names on the Traefik Hub page of the middleware the owner named as the model. Go sends them as `X-Ratelimit-Limit` and so on over HTTP/1.1; names ignore case. The IETF `RateLimit` and `RateLimit-Policy` fields are a draft with another syntax and stay out.
  By: explore
- Q: What is the setting called, and what is its default?
  Rank: additive asked — new setting on the owner's policy; Desired "switched on by configuration"
  Decision: assumed — `rateLimitQuotaHeaders`, boolean, default `false` as Traefik's `responseHeaders`. That name's local equivalent, `rateLimitResponseHeaders`, exists with default true and means `Retry-After`. Read only on the owner; in the ownership key.
  By: explore
- Q: What does the client receive when the backend sends its own `X-RateLimit-*`?
  Rank: additive incidental — only new behaviour behind a setting that is off; no criterion names backend headers
  Decision: resolved — two lines per name, the plugin's first. Measured on Traefik v3.7.19 and v3.8.3; Go's `ReverseProxy` and Traefik's fast proxy both append. No wrapper. The docs say it, and say to leave the setting off or stop the backend's headers there. Traefik's `headers` middleware removes both lines, so it is not a fix.
  By: explore
- Q: Do the headers appear on a later AppSec, ModSecurity or captcha-rule answer to an allowed request?
  Rank: additive incidental — no existing answer changes with the setting off; the requirement puts LAPI, AppSec and ModSec answers out of scope and this adds no code to them
  Decision: assumed — yes. The request was counted, so the values are true. AppSec's relay and ModSecurity's `WriteBlock` replace a same-name header their WAF sends, so no duplicate there. Requests answered before the rate limit (trusted clients, `ban` rules, LAPI) carry none.
  By: explore
- Q: Does the challenge page of a `captcha` bucket over its limit carry them?
  Rank: additive incidental — new headers on a page this leg already writes; no criterion names the page
  Decision: assumed — yes, with that bucket's values (`Remaining: 0`), by the one rule. It still carries no `Retry-After`: solving the captcha, not waiting, lets the client in. The posted captcha form and widget files are not counted, so they carry none.
  By: explore
- Q: Which bucket supplies the values when several count the request?
  Rank: additive incidental — new field on `Verdict`, one production caller; no criterion names the rule
  Decision: assumed — the answering bucket; else the `ratelimit` or `captcha` bucket with the lowest `Remaining`, first in list order on a tie. `log` buckets and skipped buckets never supply them. Only `log` buckets counted: no headers.
  By: explore
- Q: What are Limit and Period for a token bucket?
  Rank: additive incidental — new values, nothing reads them today; no criterion names them
  Decision: assumed — `burst` and the time an empty bucket takes to fill (`burst` x `window` / `requests`), as the library defines them. With the default `burst` they equal `requests` and `window`, the sliding window's values.
  By: explore
- Q: What does Reset mean, and may it be smaller than `Retry-After`?
  Rank: additive incidental — new value; no criterion names it
  Decision: assumed — seconds from now: to the end of the current window (sliding window, when the previous window still weighs, so the full limit is not back) or until the bucket is full (token bucket). With the sliding window it can be smaller than `Retry-After`: the buckets spec has a deny 15 s before the window end with `Retry-After: 45`. The docs say to retry by `Retry-After`. The IETF draft has the same rule for its own fields (draft-12: `Retry-After` MUST take precedence).
  By: explore
- Q: Which unit do Reset and Period use?
  Rank: additive incidental — new values; no criterion names a unit
  Decision: assumed — whole seconds rounded up, as `Retry-After`. Traefik's pages state no unit. The third-party plugin MichNG/traefik-distributed-rate-limit sends seconds for Reset and a duration string (`10s`) for Period; a weak hint, not followed for Period so both read alike. A counted hit always leaves Reset above 0, so no minimum is needed.
  By: explore
- Q: Can Reset be uselessly large?
  Rank: additive incidental — no code; a check of an existing bound
  Decision: resolved — no saturation. A bucket whose full refill exceeds 8760h fails at startup, so Reset and Period stay at or below 31536000.
  By: explore
- Q: Is `Remaining` exact with several replicas?
  Rank: additive incidental — documentation only
  Decision: resolved — with `rateLimitSyncRate: 0` or `tokenBucket`, yes, at the time of the hit. In buffered mode every value is this replica's view (`windowcounter.Status`), and during a Redis outage it is its local count. The docs say it.
  By: explore
- Q: When are no headers sent?
  Rank: additive incidental — new behaviour behind a setting that is off; no criterion names these cases
  Decision: assumed — setting off, nothing counted (`bypassRateLimit`, no matching bucket, policy not loaded), only `log` buckets counted, or a counter error, even after an earlier bucket counted the request.
  By: explore
