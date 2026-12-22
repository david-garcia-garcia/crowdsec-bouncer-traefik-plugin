# Design

## Context

See `proposal.md` for the motivation. The library status of both algorithms already carries limit, remaining, period and reset; the two adapters in `pkg/ratelimit` drop them. `Charge` owns the walk and the rounding of `Retry-After`. `serveRateLimit` owns the response of the step. AppSec, ModSecurity, the captcha action rule and the backend run after it on the same response writer.

## Goals / Non-Goals

**Goals:**

- One owner per job: the adapters map, `Charge` selects and rounds, `serveRateLimit` writes.
- No branch on the algorithm outside the adapters.

**Non-Goals:**

- Controlling what a backend sends under the same names.
- Quota headers on requests that no bucket counted.

## Decisions

- **D1. The values travel in the existing types.** `Status` gains `Limit`, `Remaining`, `Period` and `Reset`. `Verdict` gains `Quota` with the same four values of one bucket; `Limit` 0 means no bucket supplied values, because a real limit is at least 1. Rejected: a second call to read the quota, which costs a Redis round trip.
- **D2. `Charge` selects the bucket.** The answering bucket wins. Without one, the lowest `Remaining` among the counted `ratelimit` and `captcha` buckets, first in list order on a tie. A counter error clears `Quota`. The caller asks for the quota with a parameter (`Policy.QuotaHeaders`), so a request on a policy without the headers does no quota work. Rejected: the lowest share of the limit. With 5 of 1000 left in one bucket and 3 of 5 in another it picks the first, but the client is stopped after 3 more requests.
- **D3. `Charge` rounds.** Period and Reset are rounded up to whole seconds next to the `Retry-After` rounding. Rounding down would announce a reset that has not happened.
- **D4. One write point.** `serveRateLimit` sets the four headers after the `Err` branch and before any answer, when `Quota.Limit` is above 0, which only happens when `Policy.QuotaHeaders` is true. Later answers inherit them from the writer; an AppSec or ModSecurity block that relays the same name replaces the plugin's line, so it is not duplicated. Rejected: removing them before AppSec, ModSecurity or the captcha page, which is code to hide values that are true.
- **D5. The library's values are sent as they are.** For a token bucket, Limit is `burst` and Period is the full refill time. Rejected: `requests` and `window`. With `requests: 10` and `burst: 30` a client would read 29 left of 10.
- **D6. Reset is not raised to `Retry-After`.** It keeps one meaning on 200 and on 429. The docs tell clients to retry by `Retry-After`.
- **D7. A separate setting.** `rateLimitQuotaHeaders` goes to `Policy.QuotaHeaders`, which is already part of the ownership key as a whole. Rejected: `rateLimitResponseHeaders`, whose default is true, so every install would start to send the headers.
- **D8. No response-writer wrapper for backend headers.** It would sit on every allowed response, streams and upgrades included, to handle a backend that also limits on the same route.

## Risks / Trade-offs

- [The backend sends the same names] → two lines per name, the plugin's first. Measured on Traefik v3.7.19 and v3.8.3 (`knowledge/research/ext_traefik_proxy_response-header-merge/`). Documented: leave the setting off on that route, or stop the backend's headers at the backend. Traefik's `headers` middleware removes both lines.
- [Buffered sliding window] → the values are the view of one replica and can differ between replicas. Documented.
- [Cost per allowed request under Yaegi] → `Charge` takes about 3 µs more with the setting on and the same time with it off, in a benchmark of one bucket on one desktop CPU. Writing the headers adds a few µs with the setting on.
- [Open PR #233 edits the same settings, policy and docs] → text conflicts only; the one that lands second resolves them.
