# Spec Delta

## ADDED Requirements

### Requirement: Quota headers are opt-in and follow the counted request
When the owner's `rateLimitQuotaHeaders` is true (default false), every response to a request that a `ratelimit` or `captcha` bucket counted SHALL carry `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Period`, and `X-RateLimit-Reset`, whatever answers it. The plugin SHALL add none of them to any other response, nor when a counter returned an error. It SHALL NOT remove or replace the backend's own headers of those names.

#### Scenario: Allowed request
- **WHEN** `rateLimitQuotaHeaders` is true and a client's first request is within the limit of a `ratelimit` bucket
- **THEN** the backend's response reaches the client with the four headers, each once

#### Scenario: Denied request
- **WHEN** `rateLimitQuotaHeaders` is true and a `ratelimit` bucket answers a request
- **THEN** the answer has the four headers and `X-RateLimit-Remaining` is `0`

#### Scenario: Setting off
- **WHEN** the owner does not set `rateLimitQuotaHeaders`
- **THEN** no allowed or denied response carries any of the four headers

#### Scenario: Captcha challenge page
- **WHEN** `rateLimitQuotaHeaders` is true and a `captcha` bucket over its limit serves the challenge page
- **THEN** the page has that bucket's four headers, with `X-RateLimit-Remaining` `0`
- **AND** it has no `Retry-After`

#### Scenario: Later answer to a counted request
- **WHEN** `rateLimitQuotaHeaders` is true, every bucket lets the request through, and AppSec, ModSecurity, or a `captcha` action rule then answers it
- **THEN** that answer has the four headers, each once
- **AND** when the relayed AppSec answer or the ModSecurity block has its own `X-RateLimit-Remaining: 77`, that value replaces the plugin's

#### Scenario: Request that no bucket counted
- **WHEN** `rateLimitQuotaHeaders` is true and a request is answered before the rate-limit step, matches a `bypassRateLimit` rule, matches no bucket, posts the captcha challenge form to the gate, or arrives while the owner is not published
- **THEN** the response has none of the four headers

#### Scenario: Counter error
- **WHEN** `rateLimitQuotaHeaders` is true, a first bucket counts the request, and the counter of a second bucket returns an error
- **THEN** the response has none of the four headers, whatever `rateLimitFailureAction` is

#### Scenario: Backend sends the same names
- **WHEN** `rateLimitQuotaHeaders` is true and the backend answers an allowed request with its own `X-RateLimit-Limit: 5`
- **THEN** the client receives two `X-RateLimit-Limit` lines, the plugin's first and the backend's second (measured on Traefik v3.7.19 and v3.8.3)

### Requirement: One bucket supplies the quota values
All four values SHALL come from the same bucket: the bucket that answers, or, when no bucket answers, the counted `ratelimit` or `captcha` bucket with the lowest remaining count, the first in list order on a tie. A `log` bucket and a skipped bucket SHALL NOT supply them. When only `log` buckets counted the request, no quota header SHALL be sent.

#### Scenario: Fewest requests left wins
- **WHEN** an allowed request leaves 5 of 1000 in bucket `per-hour` and 3 of 5 in bucket `per-second`
- **THEN** `X-RateLimit-Limit` is `5` and `X-RateLimit-Remaining` is `3`

#### Scenario: Tie goes to the first bucket
- **WHEN** an allowed request leaves 2 in each of two buckets with different limits
- **THEN** the values are those of the bucket that is first in the list

#### Scenario: The answering bucket wins
- **WHEN** a `captcha` bucket is over its limit and a later `ratelimit` bucket answers the request
- **THEN** the values are those of the `ratelimit` bucket

#### Scenario: Log bucket never supplies the values
- **WHEN** a `log` bucket with 0 left and a `ratelimit` bucket with 9 left count the same request
- **THEN** `X-RateLimit-Remaining` is `9`

#### Scenario: Only log buckets
- **WHEN** `rateLimitQuotaHeaders` is true and only `log` buckets count the request
- **THEN** the response has none of the four headers

### Requirement: Quota values follow the owner's algorithm
`X-RateLimit-Remaining` SHALL be the whole requests left after this one, never below 0. Period and Reset SHALL be whole seconds, rounded up.

- `slidingWindow`: Limit is `requests`, Period is `window`, Reset is the time to the end of the current window, when the previous one can still weigh.
- `tokenBucket`: Limit is `burst`, Period is the time to fill an empty bucket, Reset is the time until this bucket is full.

In buffered mode the values SHALL be this replica's view.

#### Scenario: Sliding window values
- **WHEN** a bucket with `requests: 3` and `window: 60s` counts a client's first request at second 45 of the window, with no hits in the previous one
- **THEN** Limit is `3`, Remaining is `2`, Period is `60`, and Reset is `15`

#### Scenario: Sliding window Reset can be earlier than Retry-After
- **WHEN** that bucket answers the client's fourth request, still at second 45
- **THEN** Remaining is `0` and Reset is `15`
- **AND** `Retry-After` is `45`

#### Scenario: Token bucket values
- **WHEN** `rateLimitAlgorithm` is `tokenBucket` and a bucket with `requests: 1`, `window: 5s`, and `burst: 3` counts a client's first request
- **THEN** Limit is `3`, Remaining is `2`, Period is `15`, and Reset is `5`

#### Scenario: Token bucket denied
- **WHEN** that client sends 3 more requests at once and the bucket answers the last one
- **THEN** Remaining is `0` and Reset is `15`
- **AND** `Retry-After` is `5`

#### Scenario: Fractions of a second round up
- **WHEN** the counter returns a Reset of 7.3 seconds
- **THEN** `X-RateLimit-Reset` is `8`

## MODIFIED Requirements

### Requirement: A ratelimit bucket answers with the rate-limit status and Retry-After
A `ratelimit` bucket that answers SHALL write the subscribing router's ban page with the owner's `rateLimitStatusCode` (default 429). The body rules SHALL be those of the ban page: no body for `HEAD`, 204, or 304, and an empty body when no ban template is loaded. `Cache-Control: no-cache, no-store` SHALL be set. The ban template SHALL receive `RemediationReason` `RATE_LIMIT`. `bouncerRemediationStatusCode` SHALL NOT change this status.

When the owner's `rateLimitResponseHeaders` is true (default), the response SHALL carry `Retry-After` with the counter's `RetryAfter` for that hit: with `slidingWindow` (`windowcounter.Status`, utilities v1.0.10+) the time until the first whole second at which one more hit on the same key is admitted with no other traffic, sliding-window weight included; with `tokenBucket` (`tokenbucket.Status`) the time until the bucket holds one token again. It SHALL be rounded up to whole seconds, at least 1. When false, no `Retry-After` is sent. `rateLimitQuotaHeaders` SHALL NOT change `Retry-After`.

The remediation header, when configured, SHALL be `a=ban,r=ratelimit,b=<bucket name>`. The answer SHALL count one usage-metrics drop with origin `plugin:ratelimit:<bucket name>` and remediation `ban` (`core_plugin_lapi_usage-metrics`).

A `captcha` bucket that answers as `ratelimit` (requirement "A captcha bucket answers with the router's captcha") SHALL write this same response for that bucket.

#### Scenario: Deny answers 429 with Retry-After
- **WHEN** a `ratelimit` bucket `login` with `requests: 3` and `window: 60s` answers a client's fourth hit at second 45 of its window, with no hits in the previous window
- **THEN** the status is 429
- **AND** `Retry-After` is `45`: 15s to the window end, then 30s until 1 + 4 x (1 - t/60) fits in 3
- **AND** the remediation header is `a=ban,r=ratelimit,b=login` when `bouncerRemediationHeadersCustomName` is set

#### Scenario: Status code setting is separate from the ban status
- **WHEN** `bouncerRemediationStatusCode` is 403 and the owner's `rateLimitStatusCode` is 503
- **THEN** a `ratelimit` bucket answers 503
- **AND** a LAPI ban still answers 403

#### Scenario: Token bucket Retry-After is the refill time
- **WHEN** `rateLimitAlgorithm` is `tokenBucket` and a `ratelimit` bucket with `requests: 1`, `window: 10s`, and `burst: 2` answers a client's third request sent at once
- **THEN** the status is 429
- **AND** `Retry-After` is `10`

#### Scenario: Response headers off
- **WHEN** the owner's `rateLimitResponseHeaders` is false and a `ratelimit` bucket answers
- **THEN** the response has no `Retry-After`

#### Scenario: Quota headers without Retry-After
- **WHEN** the owner sets `rateLimitResponseHeaders: false` and `rateLimitQuotaHeaders: true` and a `ratelimit` bucket answers
- **THEN** the response has the four quota headers
- **AND** it has no `Retry-After`
