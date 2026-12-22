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
| **Rate limit (token bucket)** | The client IP is looked up in the decisions, then the request is counted in Redis | Redis (Dragonfly) |
| **AppSec** | The client IP is looked up in the decisions, then AppSec inspects the request | CrowdSec |
| **ModSecurity** | The client IP is looked up in the decisions, then ModSecurity inspects the request | OWASP CRS container (Apache) |

The decisions are 20,000 banned IPs in memory (`lapiMode: stream`), so looking one up asks no service.

The rate limit has two algorithms ([`rateLimitAlgorithm`](configuration.md#ratelimitalgorithm)), and they do not cost the same:

| Algorithm | How often it asks Redis | In this benchmark |
| --- | --- | --- |
| **Token bucket** (`tokenBucket`) | Once per bucket on every request. The test has one bucket, per client IP | **Used** |
| **Sliding window** (`slidingWindow`, the default) | In the background, every 200 ms by default. A request waits for Redis only the first time its counter is seen in a window | Not measured |

### Test conditions

- **The plugin is compiled into Traefik**, not interpreted. Traefik is version 3.8.3 and has 2 CPU cores. The other services and the clients run on the same machine, on other cores.
- Each client sends 10 small GET requests per second, one at a time: 1,000 clients are 10,000 requests per second.
- No request is banned, blocked or over the limit, so every one should be answered.
- AppSec uses the CrowdSec collections `appsec-virtual-patching` and `appsec-generic-rules`. ModSecurity uses CRS at paranoia level 1.
- AppSec may open 128 connections and ModSecurity 100. See [Connections and load](connections.md).
- Values are the median of three runs.

### Results, plugin compiled

All the setups keep up with 10,000 requests per second, the most this test sends, and no request fails. The difference is in the CPU and in the response time:

| | Without the plugin | Rate limit<br>(token bucket) | AppSec | ModSecurity |
| --- | ---: | ---: | ---: | ---: |
| CPU of Traefik, at 1,000 requests/s | 0.17 cores | 0.22 cores | 0.25 cores | 0.24 cores |
| CPU of the service, at 1,000 requests/s | – | 0.06 cores | 0.31 cores | 0.63 cores |
| CPU of Traefik, at 10,000 requests/s | 0.88 cores | 1.15 cores | 1.28 cores | 1.78 cores |
| CPU of the service, at 10,000 requests/s | – | 0.41 cores | 2.75 cores | 6.14 cores |
| Response time (p95), at 1,000 requests/s | 0.4 ms | 0.5 ms | 0.8 ms | 1.2 ms |
| Response time (p95), at 10,000 requests/s | 0.7 ms | 0.8 ms | 7 ms | 58 ms |
| Highest memory of Traefik | 107 MiB | 67 MiB | 143 MiB | 145 MiB |

"p95" is the time within which 95% of the requests are answered.

- **The rate limit is the cheapest**, even with the token bucket, which asks Redis on every request. It stays close to Traefik without the plugin in every measure.
- **With a WAF, most of the CPU goes to the WAF, not to Traefik.** Per 1,000 requests per second, give CrowdSec about a third of a core for AppSec, or the CRS container about two thirds.
- **Up to 6,000 requests per second, a WAF adds about 1 ms.** Above that, the response time grows faster with ModSecurity than with AppSec.

The charts show the full test. The gray line is Traefik without the plugin: the closer a line is to it, the less the check costs.

![CPU and memory of Traefik, response time, and CPU of the service each check asks, from 25 to 1,000 concurrent clients. The rate limit stays close to Traefik without the plugin. The response time of AppSec and ModSecurity rises after 600 clients, more for ModSecurity. The ModSecurity container uses about twice the CPU of CrowdSec.](../.assets/cost-per-check.svg)

> [!IMPORTANT]
> AppSec and ModSecurity do not protect from the same things, so speed alone does not decide between them. In this setup, ModSecurity blocked a generic SQL injection and a generic XSS attempt in the query string, and AppSec let both through. Both blocked a request for `/.env`. What AppSec checks depends on the CrowdSec collections installed.

Large request bodies cost much more than these small GET requests. See [ModSecurity › What to expect](modsecurity.md#what-to-expect-speed).
