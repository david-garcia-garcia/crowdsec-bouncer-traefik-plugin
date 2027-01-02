[Documentation](README.md) › Yaegi vs compiled

# Yaegi vs compiled

Traefik can run this plugin in two ways:

- **Interpreted.** Traefik takes the source code of the plugin and runs it through [Yaegi](https://github.com/traefik/yaegi), a Go interpreter. This is how the plugin runs when it is installed from the Traefik catalog or as a local plugin.
- **Compiled.** The plugin is built into the Traefik binary, like Traefik's own middlewares. This needs a custom build of Traefik.

The plugin does the same in both cases, but not at the same cost. This page explains the difference and shows a benchmark of it.

> [!WARNING]
> **Do not run middlewares as Yaegi plugins in production**
>
> A middleware runs on every request, so with Yaegi the interpreter works on every request too.
>
> Two problems seen in production are reported upstream:
>
> - **High CPU and memory:** [Traefik #12213](https://github.com/traefik/traefik/issues/12213). Compiling the same middlewares into Traefik, without changing a line of them, made the memory problem go away and lowered CPU use notably.
> - **No useful profiling:** [Yaegi #1712](https://github.com/traefik/yaegi/pull/1712). In a Go profile, every interpreted function is an anonymous closure of Yaegi, so a profile does not show which middleware, or which part of it, uses the CPU or the memory.
>
> For production traffic, use a Traefik build that **compiles the middlewares into the binary**. See the [traefik-with-plugins](https://github.com/david-garcia-garcia/traefik-with-plugins) project for more details.

## Benchmark

This benchmark answers one question: how much traffic can Traefik handle with the plugin interpreted, and how much with the plugin compiled?

A group of clients sends requests to a small web server through Traefik, and the plugin checks each request before it goes through. The test starts with 25 clients at once and grows to 1,000. At each step it records how much CPU and memory Traefik uses, how long the requests take, and how many are answered.

The same test is done for each way of running the plugin, and nothing else changes:

- **Yaegi v1**, the interpreter Traefik uses by default.
- **Yaegi v2**, a newer and faster interpreter, experimental in Traefik 3.8. The plugin's logs appear there only when Traefik runs with `log.level: DEBUG` (see [`logLevel`](configuration.md#loglevel)).
- **Compiled** into the Traefik binary.

### What the plugin checks in this test

For each request, the plugin does two things:

1. **Looks up the client IP in the CrowdSec decisions.** They are in memory (`lapiMode: stream`), with 20,000 banned IPs.
2. **Counts the request for the rate limit**, with the token bucket algorithm (`rateLimitAlgorithm: tokenBucket`). It makes one call to Redis (Dragonfly in this test) for every request. The default algorithm, the sliding window, is compared in [What each check costs](cost-per-check.md).

No client is banned or over the limit, so every request should be answered. AppSec, ModSecurity and captcha are off.

### Test conditions

- Traefik 3.8.3 has 2 CPU cores. CrowdSec, Redis and the clients run on the same machine, on other cores.
- Each client sends 10 requests per second, one at a time: 1,000 clients are 10,000 requests per second.
- Each test is repeated three times. The results show the median.
- The compiled Traefik is built for the test with this plugin only, with the method of traefik-with-plugins.

### Results

| | Yaegi v1<br>(Traefik's default) | Yaegi v2<br>(experimental) | **Compiled** |
| --- | ---: | ---: | ---: |
| Keeps up with | 2,000 requests/s | 6,000 requests/s | **10,000 requests/s or more** |
| CPU the plugin adds, at 1,000 requests/s | 0.63 cores | 0.27 cores | **0.05 cores** |
| Response time (p95), at 1,000 clients | 288 ms, and 54% fail | 124 ms | **0.8 ms** |
| Highest memory of Traefik | 463 MiB | 421 MiB | **67 MiB** |

"Keeps up with" is the highest load at which at least 95% of the requests are answered and fewer than 1% fail. "CPU the plugin adds" is what Traefik uses with the plugin, minus what it uses without it. "p95" is the time within which 95% of the requests are answered.

Compiled, the plugin costs about **12 times less CPU than on Yaegi v1** and 5 times less than on Yaegi v2, and it never became the limit: the test ends at 10,000 requests per second.

The charts show the full test, from 25 to 1,000 clients. The gray line is Traefik without the plugin: the closer a line is to it, the less the plugin costs.

![CPU, memory, response time and requests answered from 25 to 1,000 concurrent clients. Compiled stays close to Traefik without the plugin in all four. Yaegi v1 uses both cores from 400 clients and Yaegi v2 from 800.](../.assets/charts/yaegi-vs-compiled.svg)

### With AppSec or ModSecurity

The same test with a WAF instead of the rate limit. The plugin looks up the decisions and then asks the WAF about every request. Traefik uses 0.27 cores without the plugin at 2,000 requests per second.

| | Yaegi v2 | **Compiled** |
| --- | ---: | ---: |
| **Decisions and AppSec** | | |
| Keeps up with | 6,000 requests/s | **10,000 requests/s or more** |
| CPU of Traefik, at 2,000 requests/s | 0.75 cores | **0.44 cores** |
| Response time (p95), at 1,000 clients | 144 ms | **7 ms** |
| **Decisions and ModSecurity** | | |
| Keeps up with | 6,000 requests/s | **10,000 requests/s** |
| CPU of Traefik, at 2,000 requests/s | 0.68 cores | **0.41 cores** |
| Response time (p95), at 1,000 clients | 162 ms | **58 ms** |

AppSec on Yaegi v2 is from one run, the rest are the median of three. ModSecurity ran with at most 100 connections. Yaegi v1 was not measured with a WAF.

## Why the interpreter costs so much here

- **CPU.** Compiled Go runs as machine code. Yaegi walks through the plugin's code step by step, for every request, on every router that uses it.
- **Memory.** Traefik also holds the interpreter and the interpreted program, and memory grows faster with load: from 114 to 421 MiB on v2, from 35 to 67 MiB compiled.
- **Profiling.** Compiled, the plugin's functions appear by name in Go's CPU and memory profiles, like the rest of Traefik.

Yaegi is the right tool to try a plugin, or for a site with little traffic: at 100 clients, the p95 response time was under 6 ms on v1 and under 1 ms on v2.
