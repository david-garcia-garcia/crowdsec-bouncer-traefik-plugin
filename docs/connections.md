[Documentation](README.md) › Connections and load

# Connections and load

The plugin asks AppSec, LAPI, ModSecurity or Redis about a request while the visitor waits. Under load, how many connections it opens to each service decides whether requests are answered, wait, or fail. Each service has one setting for it, and the defaults suit services that run next to Traefik.

| Setting | Service | Default | Used by |
| --- | --- | ---: | --- |
| [`appsecMaxConnections`](configuration.md#appsecmaxconnections) | AppSec | `128` | Every inspected request |
| [`modsecMaxConnections`](configuration.md#modsecmaxconnections) | ModSecurity | `128` | Every inspected request |
| [`lapiMaxConnections`](configuration.md#lapimaxconnections) | LAPI | `128` | Lookups in `live` and `none`, background calls |
| [`rateLimitRedisMaxConnections`](configuration.md#ratelimitredismaxconnections) | Redis | `64` | Rate limit: every request with `tokenBucket`, less often with `slidingWindow` |

Each value counts per service and per Traefik replica. Set it on the middleware that connects; the routers that share that connection share its limit.

## How the limit works

- A connection carries **one call at a time**. 128 connections are 128 calls at the same moment.
- Connections open when they are needed and **stay open for the next call**. One that is idle for 30 seconds is closed (90 seconds for ModSecurity).
- When all of them are busy, the next call **waits its turn**. The wait counts towards the timeout of the call (`appsecHttpTimeout`, `modsecHttpTimeout`, `lapiHttpTimeout`), so a request never waits longer than that. For the rate limit, the wait is 200 ms at most.
- A call that runs out of time is a failure: the router's [failure action](failure-modes.md) decides.

## Choose a value

The defaults fit most deployments. To check one, compare it with the traffic of one Traefik replica:

```text
requests per second = connections / seconds one call takes
```

The time of a call is the network round trip plus the work of the service. The most each number of connections allows:

| One call takes | 8 connections | 32 | 64 | 128 |
| --- | ---: | ---: | ---: | ---: |
| 1 ms (same host) | 8,000/s | 32,000/s | 64,000/s | 128,000/s |
| 5 ms (same region) | 1,600/s | 6,400/s | 12,800/s | 25,600/s |
| 20 ms | 400/s | 1,600/s | 3,200/s | 6,400/s |
| 50 ms (slow rules, large bodies) | 160/s | 640/s | 1,280/s | 2,560/s |

This is the ceiling that the connections set. The CPU of Traefik or of the service can run out before.

- **Raise it** when the service is far away or slow and has CPU to spare.
- **Do not raise it** when the service is out of CPU. More calls at once make each one slower.
- **Lower it** to protect a small service from many Traefik replicas. Ten replicas at 128 can open 1,280 connections.

## Benchmark

> [!NOTE]
> **Every number in this benchmark is with the plugin compiled into Traefik**
>
> Interpreted by Yaegi, which is how Traefik runs plugins by default, the plugin needs more CPU and handles less traffic. See [Yaegi vs compiled](yaegi-vs-compiled.md) for the difference.

This benchmark shows what the limit changes under load. A growing number of clients sends requests through Traefik, and the plugin asks one service about each request. The same test is repeated with a different number of connections.

- **The plugin is compiled into Traefik**, not interpreted. Traefik is version 3.8.3 and has 2 CPU cores. The services run on the same machine, on other cores.
- Each client sends 10 small GET requests per second, one at a time: 1,000 clients are 10,000 requests per second.
- No request is a threat or over a limit, so every one should be answered. A request the plugin could not check is blocked and counts as failed.

### Why there is a limit

The first test compares the default with two setups that have no maximum: every call that finds no free connection opens a new one, and only some are kept for later. The plugin checks CrowdSec decisions and AppSec. The values are the median of three runs.

![Requests answered per second. With 128 connections, all kept, it grows to about 14,500 at 1,500 clients and holds. With no maximum and 512 kept it falls after 1,000 clients, with 10 kept after 800.](../.assets/connections-appsec.svg)

| Connections to AppSec | 1,000 clients | 1,500 clients | 2,000 clients |
| --- | ---: | ---: | ---: |
| **128 at most, all kept** (the default) | 9,865/s | 14,573/s | 14,212/s, none failed |
| No maximum, 512 kept | 9,885/s | 6,016/s | 34 to 99% failed |
| No maximum, 10 kept | 4,934/s | 94 to 99% failed | over 99% failed |

Without a maximum, two things go wrong:

1. **Local ports run out.** A connection that is not kept is closed after its call, and Linux holds its port for 60 seconds. With about 28,000 ports to one address, that is some 470 new connections per second. Past that, a call fails with `cannot assign requested address`.
2. **Calls pile up.** Every slow answer leaves more calls running at once, and each one takes CPU from the rest, until they time out. After 5 failures in a row the [backoff gate](failure-modes.md#when-a-waf-is-down-failure-action-and-backoff) stops asking AppSec for 10 seconds, and with the default `passthrough` those requests are **not inspected**.

With a maximum, calls wait for a connection instead: at 2,000 clients, the p95 response time stayed under 128 ms and no request failed.

### How many connections

The next test changes only the number of connections, with 1,500 clients (15,000 requests per second). The values in this section and the next are from one run each, so small differences mean nothing.

| Connections | AppSec | ModSecurity | Redis (rate limit with token bucket) |
| --- | ---: | ---: | ---: |
| 16 | 12,263/s | not measured | 14,677/s |
| 32 | 13,957/s | 9,593/s | 14,821/s |
| 64 | 14,704/s | 10,637/s | 14,478/s |
| 128 | 13,181/s | 11,012/s | 14,622/s |
| 256 | 10,532/s | 11,210/s | not measured |

Next to Traefik, the exact number matters little: no request failed in any of them. For AppSec, 256 is worse than 64 or 128.

**LAPI** is different. With `lapiMode: none`, which asks LAPI about every request, it answered between 1,000 and 1,300 lookups per second with any number of connections, and used more than 8 CPU cores to do it. Above that, lookups queue until some of them time out. More connections do not help there. `lapiMode: stream` does, because it does not ask LAPI per request.

### A service that is far away

The Redis rows are the rate limit with the token bucket algorithm, which makes one call to Redis per request. With 5 ms of network delay, the connections become the ceiling, close to what the formula gives:

| Service, with 5 ms of delay | Formula | Measured |
| --- | ---: | ---: |
| Redis, 8 connections | 1,600/s | 1,517/s |
| Redis, 32 connections | 6,400/s | 6,087/s |
| Redis, 64 connections (the default) | 12,800/s | 11,058/s |
| AppSec, 128 connections (the default) | 25,600/s | 13,337/s, the same as without delay: the CPU of Traefik runs out first |

A rate limit with too few connections does not only slow down. With 8 connections and 600 clients, 36% of the requests were not counted, because no connection was free within 200 ms. With the default `rateLimitFailureAction: passthrough`, those requests go through **without a limit**.

## When it is too low

| What you see | What it means |
| --- | --- |
| Log line `appsecQuery:unreachable` with `context deadline exceeded`, and AppSec has free CPU | Calls wait for a connection. Raise `appsecMaxConnections`. |
| The same line, and AppSec or Traefik is out of CPU | More connections do not help. Add CPU or replicas. |
| Requests over a rate limit go through, and Redis has free CPU | Requests are not counted in time. Raise `rateLimitRedisMaxConnections`. |
| Log line with `cannot assign requested address` | Traefik has no free local ports. Look for another client on the same host that opens many connections. |

The [decision cache in Redis](configuration.md#redis-cache) (`lapiRedis*`) has no setting: it uses 8 connections per Redis host.
