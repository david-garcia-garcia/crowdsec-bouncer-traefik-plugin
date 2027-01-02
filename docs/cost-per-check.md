[Documentation](README.md) › What each check costs

# What each check costs

The plugin can check a request in several ways: against the CrowdSec decisions, against a rate limit, and with a WAF (AppSec or ModSecurity). Each check takes CPU in Traefik, and most of them also ask another service, which needs CPU of its own. This page compares them, to help decide which ones to turn on and what to give each service.

## Benchmark

> [!NOTE]
> **Every number in this benchmark is with the plugin compiled into Traefik**
>
> Interpreted by Yaegi, which is how Traefik runs plugins by default, the plugin needs more CPU and handles less traffic. See [Yaegi vs compiled](yaegi-vs-compiled.md) for the difference.

A group of clients sends requests to a small web server through Traefik. The test starts with 25 clients at once and grows to 1,000, and at each step it records the CPU and memory of Traefik, the CPU of the other service, how long the requests take, and how many are answered. The same test is done with each of these setups:

| Setup | What happens to each request | Service it asks |
| --- | --- | --- |
| **Traefik without the plugin** | It goes straight to the web server | None |
| **Decisions** | The client IP is looked up in the CrowdSec decisions | None |
| **Rate limit** | The client IP is looked up in the decisions, then the request is counted | Redis (Dragonfly) |
| **AppSec** | The client IP is looked up in the decisions, then AppSec inspects the request | CrowdSec |
| **ModSecurity** | The client IP is looked up in the decisions, then ModSecurity inspects the request | OWASP CRS container (Apache) |

The decisions are 20,000 banned IPs in memory (`lapiMode: stream`), so looking one up asks no service.

The rate limit has two algorithms ([`rateLimitAlgorithm`](configuration.md#ratelimitalgorithm)), and the benchmark has a result for each:

| Algorithm | What a request waits for |
| --- | --- |
| **Sliding window** (`slidingWindow`, the default) | Two reads from Redis, unless the same client sent another request less than 200 ms before ([`rateLimitSyncRate`](configuration.md#ratelimitsyncrate)). The count is written in the background |
| **Token bucket** (`tokenBucket`) | One call to Redis, on every request |

### Test conditions

- **The plugin is compiled into Traefik**, not interpreted. Traefik is version 3.8.3 and has 2 CPU cores. The other services and the clients run on the same machine, on other cores.
- Each client sends 10 small GET requests per second, one at a time: 1,000 clients are 10,000 requests per second.
- The requests come from 20,000 client IPs at random, so the same IP rarely comes back within 200 ms. The rate limit has one bucket, per client IP.
- No request is banned, blocked or over the limit, so every one should be answered.
- AppSec uses the CrowdSec collections `appsec-virtual-patching` and `appsec-generic-rules`. ModSecurity uses CRS at paranoia level 1.
- AppSec may open 128 connections and ModSecurity 100 (the default is 128 for both). See [Connections and load](connections.md).
- Values are the median of three runs.

### Results, plugin compiled

All the setups keep up with 10,000 requests per second, the most this test sends, and no request fails. The difference is in the CPU and in the response time. "p95" is the time within which 95% of the requests are answered.

| At 1,000 requests/s | CPU of Traefik | CPU of the service | Response time (p95) |
| --- | ---: | ---: | ---: |
| Traefik without the plugin | 0.17 cores | – | 0.4 ms |
| Decisions | 0.17 cores | – | 0.5 ms |
| Rate limit, sliding window | 0.24 cores | 0.09 cores | 0.7 ms |
| Rate limit, token bucket | 0.22 cores | 0.06 cores | 0.5 ms |
| AppSec | 0.25 cores | 0.31 cores | 0.8 ms |
| ModSecurity | 0.24 cores | 0.63 cores | 1.2 ms |

| At 10,000 requests/s | CPU of Traefik | CPU of the service | Response time (p95) |
| --- | ---: | ---: | ---: |
| Traefik without the plugin | 0.88 cores | – | 0.7 ms |
| Decisions | 0.89 cores | – | 0.7 ms |
| Rate limit, sliding window | 1.23 cores | 0.60 cores | 1.9 ms |
| Rate limit, token bucket | 1.15 cores | 0.41 cores | 0.8 ms |
| AppSec | 1.28 cores | 2.75 cores | 7 ms |
| ModSecurity | 1.78 cores | 6.14 cores | 58 ms |

The memory of Traefik stays under 150 MiB in all of them.

- **Decisions are almost free.** With `lapiMode: stream`, the difference with Traefik alone is within the noise of the test.
- **The rate limit costs little with both algorithms.** With many different clients, the token bucket is slightly cheaper than the default, because it asks Redis once instead of twice. The sliding window saves calls only when the same client sends several requests within 200 ms.
- **With a WAF, most of the CPU goes to the WAF, not to Traefik.** Per 1,000 requests per second, give CrowdSec about a third of a core for AppSec, or the CRS container about two thirds.
- **Up to 6,000 requests per second, a WAF adds about 1 ms.** Above that, the response time grows faster with ModSecurity than with AppSec.

The charts show the full test. The gray line is Traefik without the plugin: the closer a line is to it, the less the check costs. Decisions alone and the sliding window are not drawn, because their lines overlap with the gray line and with the token bucket. On the documentation site, a click on their names in the legend shows them.

![CPU and memory of Traefik, response time, and CPU of the service each check asks, from 25 to 1,000 concurrent clients. The rate limit stays close to Traefik without the plugin. The response time of AppSec and ModSecurity rises after 600 clients, more for ModSecurity. The ModSecurity container uses about twice the CPU of CrowdSec.](../.assets/charts/cost-per-check.svg)

> [!IMPORTANT]
> AppSec and ModSecurity do not protect from the same things, so speed alone does not decide between them. In this setup, ModSecurity blocked a generic SQL injection and a generic XSS attempt in the query string, and AppSec let both through. Both blocked a request for `/.env`. What AppSec checks depends on the CrowdSec collections installed.

Large request bodies cost much more than these small GET requests. See [ModSecurity › What to expect](modsecurity.md#what-to-expect-speed).
