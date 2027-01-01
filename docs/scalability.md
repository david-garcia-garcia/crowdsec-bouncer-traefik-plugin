[Documentation](README.md) › Plan for load

# Plan for load

Four decisions set how much traffic Traefik can take with this plugin. Take them in this order.

## 1. Compile the plugin into Traefik

Traefik runs a catalog or local plugin through an interpreter, on every request. Compiled into the binary, as in [traefik-with-plugins](https://github.com/david-garcia-garcia/traefik-with-plugins), the same plugin keeps up with at least five times the traffic of Traefik's default. See [Yaegi vs compiled](yaegi-vs-compiled.md).

## 2. Turn on the checks you need, where you need them

- **Decisions in `stream` mode** are answered from memory. `live` and `none` ask LAPI while the visitor waits: `none` on every request, `live` for each address it does not have cached. See [LAPI modes](decisions.md#lapi-modes).
- **AppSec and ModSecurity** add one call to another service per request. Skip them where they add nothing, such as static files, with the `bypassAppsec` and `bypassModsec` actions of [`bouncerActionRules`](configuration.md#bounceractionrules).
- **The rate limit** asks Redis while the visitor waits: one call per bucket with `tokenBucket`. The default sliding window makes two, but none when the same client sent another request less than 200 ms before. See [Rate limit](rate-limit.md).

What each one costs, measured: [What each check costs](cost-per-check.md).

## 3. Size the connections

Every check that asks another service needs a free connection to it. The defaults suit services next to Traefik; a slow or distant one needs more. See [Connections and load](connections.md).

A WAF that inspects request bodies needs its own sizing: CPUs, memory, and a setting or two of its own. CrowdSec AppSec, for example, inspects one request at a time by default. See [Compare the WAFs under load](waf-comparison.md).

## 4. Add replicas

| | With several Traefik replicas |
| --- | --- |
| Decisions | Each replica keeps its own copy in memory. In `live` mode they can reuse each other's answers with [`lapiRedisEnabled`](configuration.md#lapiredisenabled) |
| Rate limit | One count for all of them, in Redis |
| Connections | Each replica opens up to its own limit: ten replicas at 128 are 1,280 connections |
| AppSec and ModSecurity | Every replica sends its requests to them, so size them for the total |
| Captcha | Nothing to share: a solved captcha is a signed cookie. Use the same [`captchaGateSecret`](configuration.md#captchagatesecret) on every replica, or visitors have to solve it again. With [`captchaGateMode: ip`](configuration.md#captchagatemode), solved captchas are shared in Redis instead |
