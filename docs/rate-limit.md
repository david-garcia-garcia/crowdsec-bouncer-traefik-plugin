[Documentation](README.md) › Rate limit

# Limit how often a client calls a route

The rate limit caps how many requests a client, a token, or a tenant sends to a route. Counters live in Redis, so every Traefik replica that runs the same middleware counts into the same total. It is off unless a middleware sets `rateLimitEnabled: true`.

There are two ways to count, and they treat a client over the limit very differently: the [sliding window](#sliding-window) keeps it out until it slows down, and the [token bucket](#token-bucket) slows it down to the limit.

- [Choose an algorithm](#choose-an-algorithm)
- [Set it up](#set-it-up)
- [Sliding window](#sliding-window)
- [Token bucket](#token-bucket)
- [The same client with both](#the-same-client-with-both)
- [Several Traefik replicas](#several-traefik-replicas)
- [Buckets](#buckets): which requests count, per what, and what happens over the limit
- [Captcha before a hard limit](#captcha-before-a-hard-limit)
- [The `ratelimit` answer](#the-ratelimit-answer)
- [Quota headers](#quota-headers)
- [One policy for several routers](#one-policy-for-several-routers)
- [When Redis is down](#when-redis-is-down)
- [Recommendations](#recommendations)
- [Check that it works](#check-that-it-works)
- [Limits of this version](#limits-of-this-version)

## Choose an algorithm

[`rateLimitAlgorithm`](configuration.md#ratelimitalgorithm) is one setting for the whole policy: the middleware with `rateLimitEnabled` chooses it, and every bucket counts with it.

| | `slidingWindow` (default) | `slidingWindow` with `rateLimitSyncRate: 0` | `tokenBucket` |
| --- | --- | --- | --- |
| **A client that keeps sending over the limit** | Stays blocked until it slows down | Stays blocked until it slows down | Gets in at the rate of the limit |
| **Burst** | Up to `requests` | Up to `requests` | Up to `burst`, set apart from the rate |
| **Count across replicas** | Up to 200 ms late | Exact | Exact |
| **Calls to Redis before the answer** | Two reads, or none if the same counter was used less than 200 ms before | Two per bucket | One per bucket |
| **Redis down** | Each replica goes on with its own count | `rateLimitFailureAction` | `rateLimitFailureAction` |
| **Good for** | Logins, scrapers, scans: a client that insists should stay out | The same, when the count must be exact or an outage must fail closed | APIs and apps with legitimate clients that send steadily or in bursts |

If in doubt, use `slidingWindow` against abuse and `tokenBucket` to share capacity between legitimate clients. A policy has one algorithm. A router applies one policy, so two routers can use different algorithms, but one router cannot combine them.

## Set it up

You need a Redis (or Dragonfly) server that every Traefik replica can reach. The connection is plain TCP, without TLS; [`rateLimitRedisPassword`](configuration.md#ratelimitredispassword) sets the password. LAPI is not needed.

One middleware with `rateLimitEnabled: true` and `bouncerEnabled: true` holds the policy and applies it to its own router. The settings go under `plugin.bouncer` of that middleware, as in [One policy for several routers](#one-policy-for-several-routers). Each **bucket** is one limit: which requests it counts, what each counter is per (`key`), and how many `requests` it admits per `window`:

```yaml
rateLimitEnabled: true
rateLimitRedisHost: redis:6379
rateLimitBuckets:
  - name: login
    method: "^POST$"
    path: "^/login$"
    requests: 5
    window: 1m
    key:
      - from: ip
  - name: per-tenant
    path: "^/t/"
    requests: 300
    window: 1m
    key:
      - from: path
        pattern: "^/t/([^/]+)/"
  - name: per-network
    requests: 1000
    window: 1m
    key:
      - from: ip
        ipv4Prefix: 24
        ipv6Prefix: 64
```

Each bucket needs a unique `name` without `:`, `requests` of at least 1, and a `window` that is a whole number of seconds, at least `1s`. Anything else fails at startup.

## Sliding window

`rateLimitAlgorithm: slidingWindow`, the default. It counts the requests of the current window and adds the count of the previous one, which weighs less every second. A request is admitted when the sum, with that request included, is not over `requests`.

![Animated diagram. With a limit of 10 requests a minute, a client sends 8 in the first minute. In the second minute those 8 still weigh, so only 4 more are admitted. The client keeps sending and stays blocked, because refused requests count too. After a pause of 27 seconds, the Retry-After of the last answer, it gets in again.](../.assets/diagrams/rate-limit-sliding-window.svg)

```text
count = requests in the current window + requests in the previous window × weight
weight = 1 at the start of the current window, 0.5 in the middle, 0 at the end
```

For example, with `requests: 10` and `window: 1m`: 8 requests in the previous minute and 5 in this one, 20 seconds into it. The count is 5 + 8 × 0.67 = 10.3, so the fifth gets a 429.

**What to expect**

- **A refused request still counts.** A client that keeps sending at the limit or above stays blocked, for hours if it goes on for hours. It gets in again when it slows down or waits for `Retry-After`.
- **A burst can use the whole limit at once.** There is no separate setting for bursts.
- **Windows start on the clock, not with the first request.** With `window: 1m` every client starts a new window when the minute changes, with `1h` on the hour, and with `24h` at midnight UTC.
- **It is cheap with a client that floods.** Most of its requests are answered from memory, with no call to Redis.

**Limitations**

- **A steady client at exactly the limit gets blocked.** With `requests: 60` and `window: 1m`, a client that sends one request every second is refused after the first minute, and stays out while it keeps that pace. At 54 a minute, all of its requests get in. Leave room above the highest rate of a legitimate client.
- **It is an estimate.** The counter knows how many requests the previous window had, not when they arrived. A client that uses its limit at the end of one window gets in again little by little during the next one, so a period as long as one window can hold almost twice `requests`.
- **The full limit can take up to two windows to come back.** After 10 requests in the first second of a minute, the client can send another 10 at once only two minutes later.
- **Very low limits are stricter than they look.** With `requests: 1` and `window: 1m`, a request in the first second of a minute blocks the next one for two minutes. For limits of a few requests per window, `tokenBucket` is more predictable.

## Token bucket

`rateLimitAlgorithm: tokenBucket`. Each counter is a bucket of tokens. A request takes one token, and tokens come back at a steady rate: `requests` per `window`. The bucket holds `burst` tokens at most, and a new client starts with a full one.

![Animated diagram. The bucket of a client holds 5 tokens and gets one back every 6 seconds. A burst of 5 requests is admitted and the sixth gets a 429. Then the client sends one request every 3 seconds, and about half of them are admitted. After a quiet period the bucket is full again, with 5 tokens and no more.](../.assets/diagrams/rate-limit-token-bucket.svg)

```yaml
rateLimitEnabled: true
rateLimitAlgorithm: tokenBucket
rateLimitRedisHost: redis:6379
rateLimitBuckets:
  - name: per-ip
    requests: 10      # one token every 6 seconds
    window: 1m
    burst: 30         # up to 30 requests at once after a quiet period
    key:
      - from: ip
```

**What to expect**

- **A refused request takes no token.** A client over the limit is not blocked: it gets in at the refill rate, however much it sends.
- **`requests` / `window` is the rate and `burst` is the burst.** `requests: 60` with `window: 1m` and `requests: 1` with `window: 1s` give the same rate. Without `burst`, a bucket holds `requests` tokens, so always set it when `window` is short.
- **`Retry-After` is short and does not move.** From an empty bucket it is `window` / `requests`, and requests sent before then do not change it.

**Limitations**

- **One window can admit `burst` + `requests`.** After a quiet period the client uses the burst and also the tokens that come back meanwhile. With `requests: 60`, `window: 1m` and the default burst, that is up to 120 in the first minute.
- **It does not stop a client that insists.** An attacker always gets the refill rate: 5 login attempts a minute are 7,200 a day. To keep it out use the sliding window, or let CrowdSec ban it.
- **Every counted request calls Redis,** also those of a client that floods. See [How many connections](connections.md) for the size of the pool.
- **It does not queue.** A request without a token is refused at once.

`burst` (at least 1) is read only with `tokenBucket`; on a `slidingWindow` policy it fails at startup. A bucket whose full refill (`burst` × `window` / `requests`) is longer than 8760h fails at startup. `algorithm` is not a bucket setting: a bucket that sets it fails at startup with a message that points to `rateLimitAlgorithm`. With `tokenBucket`, `rateLimitSyncRate` is not read.

## The same client with both

The same 52 requests, with a limit of 10 a minute. The client sends twice the limit for two minutes, then slows down to 6 a minute:

![Animated diagram. While the client sends 20 requests a minute, the sliding window admits 10 of 40 and the token bucket 29 of 40. When it slows down to 6 a minute, the sliding window admits 8 of 12, after refusing the first 4, and the token bucket admits all 12.](../.assets/diagrams/rate-limit-comparison.svg)

| | Sliding window | Token bucket (`burst: 10`) |
| --- | --- | --- |
| 40 requests at 20 a minute | 10 admitted, then none | 29 admitted: the burst, then 10 a minute |
| 12 requests at 6 a minute | 8 admitted, after the old count loses weight | 12 admitted |

## Several Traefik replicas

All the replicas count in the same Redis. What changes is when they ask it.

### The default: count in memory, sync every 200 ms

With `slidingWindow` and the default [`rateLimitSyncRate: 200ms`](configuration.md#ratelimitsyncrate), each replica counts in its memory and writes to Redis every 200ms. A request reads the current and the previous count of its bucket from Redis before the answer, unless the same key was counted less than one sync interval before.

![Animated diagram. Two Traefik replicas count in memory, and every 200 ms each one adds its new requests to Redis and gets the total back. Between two syncs both can admit the tenth request, so the total ends at 11. When Redis is down, each replica goes on with its own count, and a client can get up to twice the limit.](../.assets/diagrams/rate-limit-buffered.svg)

A replica can then admit more than the limit, by the hits the other replicas have not written yet. This matters with low limits and fast clients: 5 logins sent at the same time through 2 replicas can all pass a limit of 3.

### Exact: ask Redis before every answer

With `tokenBucket`, or with `slidingWindow` and `rateLimitSyncRate: 0`, every request is counted in Redis before the answer.

![Animated diagram. Every request is counted in Redis before the answer, so a client at its limit gets a 429 through any replica. When Redis is down, requests get the failure action. After 5 failures the replica skips Redis for 10 seconds and requests get the backoff action. Then one request tries Redis again.](../.assets/diagrams/rate-limit-exact.svg)

The count is exact across replicas. The cost is one Redis call per counted bucket with the token bucket and two with the exact sliding window, one bucket after another. If Redis does not answer, the [failure action](#when-redis-is-down) applies.

What each one costs in CPU and response time is in [What each check costs](cost-per-check.md).

### What Redis and Traefik store

| | In Redis, per client and bucket | In the memory of each replica |
| --- | --- | --- |
| `slidingWindow`, default | One counter per window, kept for two windows | The same counters, for up to two windows |
| `slidingWindow`, `rateLimitSyncRate: 0` | One counter per window, kept for two windows | Nothing |
| `tokenBucket` | One hash, `rl:<middleware>:<bucket>:<hash>:tb`, kept for one full refill | Nothing |

- A long `window` with a key of many values, such as `ip` with `window: 24h`, keeps one counter for each of them for up to two days.
- If Redis loses its data, every counter starts from zero, and every token bucket starts full.
- Windows and refills use the clock of each Traefik replica. Keep the clocks in sync (NTP).

## Buckets

**Where it runs.** After the CrowdSec decision lookup and before AppSec, ModSecurity, and the captcha of a `captcha` rule (see [Order of the checks](how-it-works.md#order-of-the-checks)). A client that CrowdSec already bans or challenges gets that answer and is not counted. A request answered by the rate limit never reaches AppSec or ModSecurity. Clients in `bouncerClientTrustedIps` and requests banned by a `ban` rule are not counted either.

**Which requests a bucket counts.** The same conditions as a [`bouncerActionRules`](configuration.md#bounceractionrules) rule, written on the bucket: `method`, `path`, `host`, `headers`, `cookies`. A bucket with none counts every request. A leading `!` negates a condition, and a missing header or cookie is matched as an empty value. Matching is case-sensitive: to ignore case, start the pattern with `(?i)` (`(?i)^/api/`). The `host` condition reads the host name in lower case, without the port and without a trailing dot.

**What each counter is per.** `key` is a list of parts joined into one counter key:

| `from` | Value |
| ------ | ----- |
| `ip` | The client IP, the one the [trusted proxy settings](how-to/behind-proxy.md) resolve. `ipv4Prefix` (1–32) and `ipv6Prefix` (1–128) count a whole network instead. |
| `header`, `cookie`, `query` | The value of the header, cookie, or query parameter named by `name`. Header names ignore case; cookie and query names do not. |
| `host` | The host name of the request in lower case, without the port and without a trailing dot. The `host` condition of a bucket reads the same value. |
| `path` | The request path. |
| `method` | The request method. |

`pattern` (a regular expression with a capture group) keeps only group 1 of the value. An empty `key` gives the whole bucket one counter. When a part has no value (no such header, no match), the bucket is skipped for that request.

**What a bucket does over its limit.** `action` is `ratelimit` (default: the [`ratelimit` answer](#the-ratelimit-answer)) or `captcha` (the router's [captcha](#captcha-before-a-hard-limit)). Any other value fails at startup.

**Order.** Buckets are checked in list order and every matching bucket counts the request. A `ratelimit` bucket over its limit answers at once, and later buckets are not counted. A `captcha` bucket over its limit does not stop the check: a `ratelimit` bucket over its limit anywhere in the list wins over it. `final: true` stops after that bucket.

## Captcha before a hard limit

![Animated diagram. Two buckets check each request in order. Over 60 requests a minute the first one asks for a captcha. After the captcha is solved, that bucket skips the client and the second one goes on counting. Over 300 a minute the second one answers 429.](../.assets/diagrams/rate-limit-captcha.svg)

Stack a `captcha` bucket and a `ratelimit` bucket on the same key:

```yaml
rateLimitBuckets:
  - name: per-ip-soft
    requests: 60
    window: 1m
    action: captcha
    key:
      - from: ip
  - name: per-ip-hard
    requests: 300
    window: 1m
    key:
      - from: ip
```

Over 60 requests a minute, the client gets this router's captcha page with the verdict header `a=captcha,r=ratelimit,b=per-ip-soft` and no `Retry-After`. Over 300 it gets the `ratelimit` answer of `per-ip-hard`. Once the client solved the captcha, `captcha` buckets stop counting it for `captchaGracePeriodSeconds` (default 24 hours): only a `ratelimit` bucket on the same key still bounds it, so always add one. Nothing checks that you did. With [`captchaGateMode: ip`](configuration.md#captchagatemode), `captcha` buckets go on counting an IP that solved the captcha, and let it through.

The captcha is the router's own (`captchaEnabled` or `captchaInstanceName` on the middleware that applies the policy). A router without a usable captcha, and a request that a [`bypassCaptcha`](how-to/captcha-off-api-routes.md) rule matches, get the `ratelimit` answer of the `captcha` bucket instead (`rateLimitStatusCode`, `Retry-After`, `a=ban,r=ratelimit,b=<bucket>`), so the limit still holds. A router without a captcha logs ERROR `crowdsec bouncer rate limit captcha unavailable` (`reason` `unsubscribed`) once each time it loads a policy with a `captcha` bucket, `rateLimitFailureAction: captcha`, or `rateLimitBackOffAction: captcha`; a router whose captcha is not available logs it with `reason` `unusable` at most every 5 seconds.

The captcha page's own requests are not counted while the router has a usable captcha: the widget files of the `custom` provider, and the posted captcha form (the field `crowdsec_captcha_challenge=v1`, which the stock page sends) when this router's captcha checks it for the rate limit. That is when the policy can answer with a captcha (a `captcha` bucket, `rateLimitFailureAction: captcha`, or `rateLimitBackOffAction: captcha`) and no `bypassCaptcha` rule matches the request: a right answer is redirected back as solved, a wrong one gets the captcha page again (`a=captcha,r=ratelimit`). Otherwise the form post is counted like any other request, so adding that field to a form does not skip the limit. A client that keeps posting that field to a router whose captcha checks it is never limited, and each post costs one call to the captcha provider. A custom captcha page without that field gets its form post counted.

## The `ratelimit` answer

HTTP `rateLimitStatusCode` (default 429) with the ban page, `Retry-After`, and the verdict header `a=ban,r=ratelimit,b=<bucket>`. `Retry-After` is the number of seconds, rounded up and at least 1, until the counter would admit one more request from that client, if it sends nothing else meantime. With the sliding window it takes the previous window's weight into account, so it can be later than the end of the current window, and requests sent before then get the same answer and still count, which pushes the time further out. With the token bucket it is the time until one token is back (`window` / `requests` from an empty bucket), and requests sent before then do not change it. The answer is reported to CrowdSec as a drop under `plugin:ratelimit:<bucket>`; the captcha page of a `captcha` bucket is a captcha drop under the same origin. `bypassRateLimit` in a [`bouncerActionRules`](configuration.md#bounceractionrules) rule exempts matching requests, for example a health check. `bypass` does not skip the rate limit.

## Quota headers

With [`rateLimitQuotaHeaders: true`](configuration.md#ratelimitquotaheaders) (default `false`), every response to a request that a `ratelimit` or `captcha` bucket counted tells the client how much of its limit is left, allowed or not:

| Header | `slidingWindow` | `tokenBucket` |
| ------ | --------------- | ------------- |
| `X-RateLimit-Limit` | `requests` | `burst` |
| `X-RateLimit-Remaining` | Whole requests left after this one. | Whole tokens left after this one. |
| `X-RateLimit-Period` | `window`, in seconds. | Seconds an empty bucket takes to fill (`burst` × `window` / `requests`). |
| `X-RateLimit-Reset` | Seconds to the end of the current window. The previous window still weighs after it, so the full limit may not be back yet. | Seconds until this bucket is full. |

Period and Reset are rounded up to whole seconds. The names are those of the distributed rate limit of Traefik Hub.

- **When to retry.** Use `Retry-After`, not `X-RateLimit-Reset`. With the sliding window, the reset can come before the next request is admitted; with the token bucket, one token can be back long before the bucket is full. `Retry-After` follows `rateLimitResponseHeaders` alone.
- **Several buckets.** All four values come from one bucket: the one that answers, or, when none does, the one with the fewest requests left (the first in the list on a tie).
- **Which responses.** The backend's response, the `ratelimit` answer, the captcha page of a `captcha` bucket (which has no `Retry-After`), and the answer of a later check: AppSec, ModSecurity, or a `captcha` rule.
- **When there are none.** The request was not counted (answered before the rate limit, exempted by `bypassRateLimit`, no matching bucket, the posted captcha form, a policy that is not loaded), the router observes the rate limit ([`bouncerRateLimitObserveOnly`](configuration.md#bouncerratelimitobserveonly) or [`bouncerObserveOnly`](configuration.md#bouncerobserveonly)), or Redis could not answer and `rateLimitFailureAction` or `rateLimitBackOffAction` applied.
- **Several replicas.** With the default `rateLimitSyncRate` of the sliding window, the values are what this replica knows, so two replicas can send different ones.
- **A backend that sends the same names.** The client receives both lines, the plugin's first. On such a route, leave the setting off or stop the backend from sending them. Traefik's `headers` middleware cannot keep one of the two: an empty value removes both. In an answer relayed from AppSec or a ModSecurity block, a header of the same name from the WAF replaces the plugin's line.

## One policy for several routers

The middleware with `rateLimitEnabled: true` opens the Redis connection and holds the whole policy: `rateLimitAlgorithm`, `rateLimitBuckets`, `rateLimitStatusCode`, `rateLimitResponseHeaders`, `rateLimitQuotaHeaders`, `rateLimitFailureAction`, and the Redis settings. It shares it as `rateLimitInstanceName` (default: its own name) and does not need `bouncerEnabled`. A router applies that policy with `bouncerEnabled: true` and the same `rateLimitInstanceName`; its own `rateLimit*` settings are not read. Attach the middleware that holds the policy to a router, as for any connection; with `bouncerEnabled: false` it lets every request of that router through.

```yaml
http:
  middlewares:
    rate-limit-policy:
      plugin:
        bouncer:
          rateLimitEnabled: true
          rateLimitInstanceName: shared
          rateLimitRedisHost: redis:6379
          rateLimitBuckets:
            - name: per-ip
              requests: 100
              window: 1m
              key:
                - from: ip
    api:
      plugin:
        bouncer:
          bouncerEnabled: true
          rateLimitInstanceName: shared
    admin:
      plugin:
        bouncer:
          bouncerEnabled: true
          rateLimitInstanceName: shared
```

**Counters per router.** Each middleware that applies the policy counts under its own name: a client that used its 100 requests through `api` still has 100 through `admin`. Routers that must share one budget use the same middleware.

**When the policy is not loaded.** A router whose `rateLimitInstanceName` no loaded middleware shares (removed, `rateLimitEnabled` turned off, or not loaded yet after a reload) lets every request through: nothing is counted, and the verdict header says `rl=fail,rl-r=no-instance`. The router logs WARN `crowdsec bouncer rate limit owner unavailable` (with `instanceName`) once when it loses the policy, and INFO `crowdsec bouncer rate limit owner available` once when it gets one back. Traefik rebuilds routers on every reload; the WARN belongs to the middleware name (`traefikName`), not to one build, so a rebuild while the policy is still missing does not repeat it, and the INFO comes from whichever build of that name gets the policy back first, also one Traefik builds after the policy returns. If `rateLimitInstanceName` changes in between, the INFO names the new instance. A router that Traefik builds while no middleware shares the policy yet (at startup, or on a reload that builds it before the owner) logs the WARN, then the INFO as soon as the policy is there. A change to the buckets, the status code, the `Retry-After` switch, the quota headers switch, the failure or backoff action, the backoff period, the algorithm, or the Redis settings opens a new connection; counts already in Redis are kept for every bucket whose name did not change, and a renamed bucket starts from zero. A change of `rateLimitAlgorithm` starts every bucket from zero: the two algorithms keep separate Redis keys. Renaming `rateLimitInstanceName` keeps the connection.

## When Redis is down

What happens depends on whether the counter asks Redis before it answers:

| Policy | While Redis is down | Answer | Backoff gate |
| ------ | ------------------- | ------ | ------------ |
| `slidingWindow` with the default buffered `rateLimitSyncRate: 200ms` | Each replica keeps counting in its own memory | The bucket's usual answer, on this replica's count | None |
| `slidingWindow` with `rateLimitSyncRate: 0` | Each counted bucket asks Redis first, and fails | `rateLimitFailureAction`, then `rateLimitBackOffAction` once the gate trips | Yes |
| `tokenBucket` | Each counted bucket asks Redis first, and fails | `rateLimitFailureAction`, then `rateLimitBackOffAction` once the gate trips | Yes |

### Buffered sliding window: the limit becomes per replica

This mode keeps limiting through a Redis outage instead of failing open or closed:

- The limit holds per Traefik replica, not across replicas. With N replicas behind a load balancer, a client spread over them can get up to N times the limit until Redis answers again.
- A client this replica has not counted yet in the current window starts from zero here, even when other replicas counted it in Redis before the outage.
- The hits counted during the outage stay in memory and are written to Redis by the first sync that succeeds, so the shared count catches up when Redis is back. Hits of the window just before the current one still weigh in proportionally; older hits no longer count.
- After a failure the replica does not call Redis for one sync interval, then tries again: the background sync, and the next request that needs to read a counter. Against a Redis that does not answer (rather than one that refuses the connection), that request waits up to 250ms.
- `rateLimitFailureAction` and `rateLimitBackOffAction` do not apply, except to a bucket reached after the 250ms the rate limit may spend on Redis for one request. A policy that sets either of them to `ban` or `captcha` logs WARN `crowdsec ratelimit failure action does not apply to a redis outage` once at load, and still loads.
- There is no backoff gate. A gate skips the counter altogether, so a gate that tripped would replace this per-replica limit with the backoff action, by default no limit at all. The counter also almost never returns an error in this mode, so a gate would not see the outage.
- Each replica logs ERROR `crowdsec ratelimit redis unavailable`, at most every 5 seconds, while its counter reports the outage, with `since` (when that replica first failed to reach Redis) and a `detail` saying the limit holds per replica. The line comes from counted requests: a replica that counts nothing logs nothing.
- Use `rateLimitSyncRate: 0` or `rateLimitAlgorithm: tokenBucket` when the limit must stay shared across replicas, or when an outage must fail closed.

### Exact sliding window and token bucket: the failure action, then the backoff gate

- Each counted bucket asks Redis before it answers. The rate limit of one request waits for Redis 250ms at most, all buckets together.
- A Redis error applies [`rateLimitFailureAction`](configuration.md#ratelimitfailureaction): `passthrough` (default), `ban` (`a=ban,r=ratelimit-failure`), or `captcha` (`a=captcha,r=ratelimit-failure`, the router's captcha; a router without one serves the ban page with `bouncerRemediationStatusCode` and `a=ban,r=captcha-downgrade`).
- A client that disconnects before Redis answers is not a Redis error: it gets HTTP 499 with `a=error,r=client-disconnected`, no failure action, and no drop.
- After 5 failures in a row (or when failures stay above about 30% of the Redis checks), the backoff gate stops calling Redis for [`rateLimitUnhealthyBackOffPeriodSecs`](configuration.md#ratelimitunhealthybackoffperiodsecs) (default 10), and [`rateLimitBackOffAction`](configuration.md#ratelimitbackoffaction) answers instead: `passthrough` (default), `ban` (`a=ban,r=ratelimit-backoff`), or `captcha` (`a=captcha,r=ratelimit-backoff`). Then one request probes Redis; a probe that gets an answer ends the backoff. So only the first failures wait up to 250ms. `rateLimitUnhealthyBackOffPeriodSecs: 0` turns the gate off: every counted request asks Redis and gets `rateLimitFailureAction`.
- There is one gate per middleware with `rateLimitEnabled`, shared by every router that applies the policy.
- With the defaults both actions are `passthrough`. With `rateLimitFailureAction: ban` (or `captcha`) and the default backoff action, an outage is closed for the first failures and open during each cooldown, and the middleware logs WARN `crowdsec bouncer backoff action laxer than failure action` once at load. To keep the outage closed, set `rateLimitBackOffAction` to the same value, or set the cooldown to `0`. A backoff action stricter than the failure action logs WARN `crowdsec bouncer backoff action stricter than failure action`, as the other gated legs do.
- A Redis that rejects the password does not trip the gate: Redis answered, so it is a setting to fix, and `rateLimitFailureAction` keeps answering every request.

### Logs

Every Redis error that reaches the plugin logs ERROR `crowdsec ratelimit redis unavailable`, with the `host` and the `error`, at most every 5 seconds. The gate logs WARN `crowdsec ratelimit backoff started` when it trips and INFO `crowdsec ratelimit backoff ended` when a probe succeeds. See [How you notice an outage](failure-modes.md#how-you-notice-an-outage).

## Recommendations

**Observe a limit before you enforce it.** Set [`bouncerRateLimitObserveOnly: true`](configuration.md#bouncerratelimitobserveonly) on the router. Requests are counted and nobody is stopped, and the [verdict header](how-to/verdict-in-access-logs.md) shows which requests a bucket would stop: `a=ban,r=ratelimit,b=login`, with `m=observe` at the end. It applies to every bucket of the router.

**Choose the numbers from real traffic.** One page load can send dozens of requests for scripts, images and API calls. Count only what costs (`path`, `method`), or leave room for whole pages.

- With the sliding window, set `requests` clearly above the busiest legitimate client in one `window`.
- With the token bucket, set `requests` / `window` to the rate a client may keep up, and `burst` to what it sends at once, such as one page load.

**Choose the key with care.**

- `ip` puts everyone behind the same office, school or mobile network in one counter. Give it a higher limit, or a `captcha` bucket first.
- A client with IPv6 usually has a whole `/64` network and can change address inside it. Set `ipv6Prefix: 64` on `ip` keys.
- A header, cookie or query value comes from the client, who can change it to get a new counter. Add a second bucket per `ip`.
- Behind a CDN or a load balancer, set the [trusted proxies](how-to/behind-proxy.md) first. Otherwise all visitors share the counter of the proxy.

**Some starting points.** They are examples, not measured values: adjust them to your traffic.

| Case | Algorithm | Bucket |
| --- | --- | --- |
| Password guessing on a login | `slidingWindow` | `requests: 10`, `window: 5m`, `key` `ip`, only `POST` on the login path |
| Scraping of a public site | `slidingWindow` | A `captcha` bucket and a higher `ratelimit` bucket, both per `ip` |
| API with a quota per customer | `tokenBucket` | `key` on the tenant in the path, `burst` for the batches customers send |
| App that polls at a fixed pace | `tokenBucket` | `requests` / `window` a little above that pace |
| Expensive route: a report, an export | `tokenBucket` | A few `requests` per `window`, and a low `burst` |

**Decide what an outage of Redis should do.** The defaults never block visitors because of Redis. To fail closed, use `tokenBucket` or `rateLimitSyncRate: 0`, and set both `rateLimitFailureAction` and `rateLimitBackOffAction` to `ban`.

**For an exact count, prefer `tokenBucket` to `rateLimitSyncRate: 0`** unless a client that insists has to stay blocked: it makes one call to Redis per bucket instead of two.

## Check that it works

Send more requests than the limit from an address that is not in `bouncerClientTrustedIps`. With the `login` bucket of [Set it up](#set-it-up), the sixth request within a minute gets 429:

```bash
for i in 1 2 3 4 5 6; do curl -s -o /dev/null -w "%{http_code}\n" -X POST https://app.example/login; done
curl -s -D - -o /dev/null -X POST https://app.example/login   # shows Retry-After
```

Set [`bouncerRemediationHeadersCustomName`](how-to/verdict-in-access-logs.md) to see the name of the bucket that answered. If the limit never applies, look for `crowdsec bouncer rate limit owner unavailable` and `crowdsec ratelimit redis unavailable` in the Traefik log. If all visitors share one counter, the plugin sees your proxy's address: see [Remediate the visitor, not the proxy](how-to/behind-proxy.md).

## Limits of this version

- Only Redis: `rateLimitStore: memory` fails at startup. The `RateLimit` and `RateLimit-Policy` headers of the IETF draft are not sent; see [Quota headers](#quota-headers) for the `X-RateLimit-*` ones. A request that would wait for a token is answered at once, never queued.
- A `path` condition is matched on the path Traefik passes to the plugin, as for `ban` and `captcha` rules: an encoded path can miss it (see [Keep captchas off API routes](how-to/captcha-off-api-routes.md), "How the path is matched"). An encoded path can also match a `final` bucket with a `path` condition and so skip the buckets after it, including buckets without `path`.
- Header, cookie, and query values come from the client. A key on them limits that value, not the client: a client that changes the value gets a new counter. They also create one Redis key per distinct value; prefer sources with few values.
- The bucket list has been tested with Traefik's file provider. Docker labels and the Kubernetes CRD may not carry a list of objects with a nested list.

All rate-limit settings are in [Configuration › Rate limit](configuration.md#rate-limit).
