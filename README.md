![GitHub](https://img.shields.io/github/license/david-garcia-garcia/crowdsec-bouncer-traefik-plugin)
![GitHub go.mod Go version](https://img.shields.io/github/go-mod/go-version/david-garcia-garcia/crowdsec-bouncer-traefik-plugin)
![GitHub tag (latest SemVer)](https://img.shields.io/github/v/tag/david-garcia-garcia/crowdsec-bouncer-traefik-plugin)
[![Build Status](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/workflows/main.yml/badge.svg)](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions)

# Crowdsec Bouncer Traefik plugin

<!-- docs-site:skip -->
<p align="center">
  <a href="https://david-garcia-garcia.github.io/crowdsec-bouncer-traefik-plugin/"><img src=".assets/docs-banner.svg" alt="Read the documentation" width="880"></a>
</p>

<p align="center">
  <a href="https://david-garcia-garcia.github.io/crowdsec-bouncer-traefik-plugin/introduction/#quick-start"><b>Quick start</b></a> ·
  <a href="https://david-garcia-garcia.github.io/crowdsec-bouncer-traefik-plugin/how-it-works/"><b>How it works</b></a> ·
  <a href="https://david-garcia-garcia.github.io/crowdsec-bouncer-traefik-plugin/configuration/"><b>Configuration</b></a> ·
  <a href="https://david-garcia-garcia.github.io/crowdsec-bouncer-traefik-plugin/how-to/"><b>How-to guides</b></a> ·
  <a href="https://david-garcia-garcia.github.io/crowdsec-bouncer-traefik-plugin/overview/#examples"><b>Examples</b></a>
</p>
<!-- /docs-site:skip -->

## What this plugin is

A CrowdSec bouncer for Traefik. For every request it decides, based on CrowdSec, whether to let the visitor through, ban them, or show them a captcha. Decisions come from community blocklists, your own CrowdSec detections, and (optionally) the CrowdSec AppSec WAF. It can also inspect the same request with an OWASP CRS sidecar running ModSecurity or Coraza (`modsecEnabled`).

It is a rewrite of [maxlerebourg/crowdsec-bouncer-traefik-plugin](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin). What changed:

- **AI-first.** OpenSpec specs, a knowledge base, and intensive test coverage, including mock and real-stack harnesses.
- **Detailed metrics in CrowdSec.** Blocked requests and their estimated bytes are reported per decision origin and per blocklist, so they show up broken down in `cscli metrics` and the CrowdSec Console. See [LAPI metrics reporting](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/concepts.md#lapi-metrics-reporting).
- **reCAPTCHA Enterprise.** Checkbox and score keys, plus classic reCAPTCHA, hCaptcha, Turnstile, and custom widgets.
- **EU CAPTCHA.** Provider `eucaptcha`.
- **Self-hosted custom captchas.** With `captchaProvider: custom`, the widget script and challenge endpoint (`captchaCustomJsUrl`, `captchaCustomChallengeUrl`) can sit behind the protected router: visitors waiting for a captcha can still load them. The answer can also be validated with a JSON body (`captchaCustomValidateBody: json`), as [Cap](https://capjs.js.org/) expects. See [Captcha settings](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/configuration.md#captcha).
- **Captcha passes stored on the visitor.** A solved captcha is remembered with a signed cookie on that browser (optionally tied to its IP). The original plugin whitelisted the IP on the server, so one solve let in every browser behind that address, and multi-instance setups needed Redis to share it.
- **No Redis needed for decisions.** The recommended setup keeps decisions in memory. For them, Redis is only useful in the `live` LAPI mode with several Traefik replicas. The optional rate limit does need Redis.
- **Per-router settings.** Each router keeps its own status code, captcha, trusted IPs, and behavior when CrowdSec is down. The original plugin shared one set of settings across every CrowdSec middleware in Traefik.
- **Captcha when CrowdSec is down.** `bouncerLapiFailureAction`, `bouncerAppsecFailureAction`, and `bouncerModsecFailureAction` choose `ban`, `passthrough`, or `captcha` when LAPI, AppSec, or the ModSecurity sidecar cannot answer; `bouncerLapiBackOffAction`, `bouncerAppsecBackOffAction`, and `bouncerModsecBackOffAction` choose the same while a backend that keeps failing is not called. The original plugin could only block or let the request through. See [Choose what happens when CrowdSec is down](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/crowdsec-down.md).
- **Soften a ban per origin with `bouncerOriginBasedDecisionRemap`.** On one router, turn a ban from a chosen origin into a captcha or a pass: the community blocklist, every blocklist, or one named list. Other routers sharing the same LAPI connection keep the original ban. See [Show a community ban as a captcha](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/community-ban-as-captcha.md).
- **Several CrowdSec engines** in one Traefik, each with its own API key, or several routers sharing one engine. See [Middleware Architecture](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/middleware-architecture.md).
- **Config reloads apply.** Changing the LAPI host, key, mode, interval, or any other setting takes effect on a Traefik configuration reload. The original plugin kept the first values until Traefik restarted.
- **IP, IP range, country, ASN, and custom scopes.** The original plugin matched the client IP only.
- **Forwarded IP header trusted only from listed proxies.** With `bouncerForwardedHeadersTrustedIps` empty, the plugin checks the connecting IP; reading the header from any peer requires `bouncerForwardedHeadersInsecure`. The original plugin read the header from any peer when that list was empty. See [Remediate the visitor, not the proxy](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/behind-proxy.md).
- **AppSec independent of the LAPI mode.** A router can run the WAF, the decision lookup, or both.
- **One request id on the ban page, in access logs, and in CrowdSec AppSec logs.** With `bouncerTraceHeadersCustomName` set (for example `X-Request-ID` from your CDN or front proxy), the id a visitor reads on the ban page and the one in Traefik access logs is also the `request_uuid` CrowdSec AppSec gives that request, so a support ticket leads to its AppSec log lines and events. The header must come from a trusted proxy or CDN. On a router with AppSec, client headers named `X-Crowdsec-Appsec-*` reach neither AppSec nor the backend, so a client cannot choose that id or any other AppSec field. See [Put a request id on the ban page](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/request-id-on-ban-page.md).
- **Client certificates for AppSec.** `appsecTlsClientCertificate` and `appsecTlsClientKey` authenticate the plugin to AppSec with mTLS, as LAPI already allowed. The original plugin did not support mTLS for AppSec. See [Use HTTPS to communicate with the Appsec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/connect-to-crowdsec.md#use-https-to-communicate-with-appsec).
- **Separate timeouts.** LAPI lookups, LAPI background calls, AppSec, ModSecurity, and captcha validation each have their own (`lapiHttpTimeout`, `lapiStreamTimeout`, `appsecHttpTimeout`, `modsecHttpTimeout`, `captchaSiteverifyHttpTimeout`), written as Go durations (`500ms`, `2s`), so a short AppSec or lookup timeout does not cut a stream download short. The original plugin used one `httpTimeoutSeconds` for all three of its calls.
- **ModSecurity or Coraza CRS in the same middleware.** `modsecEnabled` sends each request to an OWASP CRS sidecar, running ModSecurity or Coraza, after LAPI and AppSec, so one middleware is the whole edge WAF. A WAF that keeps failing is skipped for a cooldown instead of banning or slowing every request. See [ModSecurity (OWASP CRS)](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/modsecurity.md).
- **Bodies without `Content-Length` are inspected.** On AppSec and ModSec, a request body without `Content-Length` (HTTP/1.1 chunked, HTTP/2, HTTP/3) is read and inspected like any other, under a per-WAF read timeout (`appsecBodyReadTimeout`, `modsecBodyReadTimeout`, `30s` by default), so leaving out the header does not skip inspection; a body that does not arrive in time gets HTTP 400. Routes that stream request bodies, such as gRPC client or bidirectional streaming and slow uploads, need a `bouncerActionRules` rule with `bypassAppsec` or `bypassModsec`, scoped by `host` or `path` and optionally a `headers: Content-Type` condition, or a higher timeout. See [Run streaming request bodies through the WAF legs](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/streaming-request-bodies.md).
- **Permanent rules with `bouncerActionRules`.** Ban, captcha, or skip checks for requests matching a path, host, method, header, or cookie, without any CrowdSec decision. For example, always show a captcha to a whole country or region by matching a country header such as `CF-IPCountry`, or skip all checks for a specific host. See [bouncerActionRules](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/configuration.md#bounceractionrules).
- **No captcha on API routes with `bypassCaptcha`.** A `bouncerActionRules` action for requests that cannot solve a captcha, such as API calls from another server: where a captcha would be served, the request goes through. Bans still apply. See [Keep captchas off API routes](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/captcha-off-api-routes.md).
- **Rate limit shared across Traefik replicas.** Named buckets, each with its own request match (path, host, method, header, cookie) and its own key (client IP or network, a header, a cookie, a query parameter, part of the path), count in Redis so every replica sees the same total. Traefik's own `rateLimit` middleware can also share its counters through Redis, but each middleware counts on one source (the client address, one header, or the host); this plugin adds named buckets with their own request match, keys built from several parts, log-only buckets, captcha buckets that show the captcha before a hard limit, one policy shared by several routers with a separate count per router, and drops reported to CrowdSec. See [Limit how often a client calls a route](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/rate-limit.md).
- **Detailed verdict header.** `bouncerRemediationHeadersCustomName` tells not only what was done (ban or captcha) but why and from where: a CrowdSec decision and its origin (`a=ban,r=lapi,o=CAPI`, `a=ban,r=lapi,o=lists:firehol_level1`), AppSec, ModSecurity, a rate-limit bucket, a rule, or an outage of one of those services. Add it to your access logs to trace every blocked request back to its cause. The original plugin only sent `ban` or `captcha`. See [See the verdict in access logs](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/verdict-in-access-logs.md).

> [!TIP]
>
> **Traefik Security**
>
> The basic middlewares you need to secure your Traefik ingress:
>
> - 🌍 **Geoblock**: [david-garcia-garcia/traefik-geoblock](https://github.com/david-garcia-garcia/traefik-geoblock) - Block or allow requests based on IP geolocation
> - 🛡️ **CrowdSec**: [david-garcia-garcia/crowdsec-bouncer-traefik-plugin](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin) - Real-time threat intelligence, AppSec, captcha, and optional ModSecurity CRS inspect
> - 🚦 **Ratelimit**: [Traefik Rate Limit](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/ratelimit/) - Control request rates and prevent abuse

> [!WARNING]
>
> **Do not run middlewares as Yaegi plugins in production.**
>
> Traefik's catalog loads plugins with [Yaegi](https://github.com/traefik/yaegi), a Go interpreter. A middleware runs on every request, so the interpreter's cost lands on every request too: high CPU and memory use ([Traefik #12213](https://github.com/traefik/traefik/issues/12213)), and no useful profiling, because interpreted functions have no name in a Go profile ([Yaegi #1712](https://github.com/traefik/yaegi/pull/1712)). For real traffic, compile the middleware into the Traefik binary, for example with [traefik-with-plugins](https://github.com/david-garcia-garcia/traefik-with-plugins). Measurements: [Yaegi vs compiled](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/yaegi-vs-compiled.md).

## What it looks like

The captcha page that ships with the plugin: the site name, a verify-you-are-human prompt, and the provider widget (hCaptcha, reCAPTCHA, reCAPTCHA Enterprise, Turnstile, EU CAPTCHA, or your own).

![Built-in captcha page: the site name, a verify-you-are-human prompt, and the provider widget](https://raw.githubusercontent.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/master/.assets/captcha.png)

What the plugin blocked, reported back to CrowdSec per decision origin and shown in the CrowdSec Console:

![CrowdSec Console: requests dropped per origin](https://raw.githubusercontent.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/master/.assets/dashboard_origins.jpg)

The Console also shows the estimated bytes dropped per origin:

![CrowdSec Console: estimated bytes dropped per origin](https://raw.githubusercontent.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/master/.assets/dashboard_bytes.jpg)

## What CrowdSec is

<img src="https://docs.crowdsec.net/img/crowdsec_logo.png" alt="CrowdSec" height="80">

> [CrowdSec](https://www.crowdsec.net/) is an open-source and collaborative IPS (Intrusion Prevention System) and a security suite.
> We leverage local behavior analysis and crowd power to build the largest CTI network in the world.

CrowdSec also provides the community blocklist: IPs that are widely reported and validated as malicious across the CrowdSec network. LAPI, CAPI, AppSec and the other CrowdSec terms are explained in [Concepts](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/concepts.md#what-crowdsec-is).

## Architecture diagram

```mermaid
flowchart LR
  User["User"]
  Traefik["Traefik"]
  Plugin["This plugin"]
  Origin["Protected app"]
  Logs["Traefik access logs"]
  Engine["CrowdSec engine"]
  LAPI["LAPI"]
  CAPI["CAPI / community lists"]
  AppSec["AppSec"]
  ModSec["CRS sidecar<br/>ModSecurity or Coraza"]
  Redis["Redis (rate limit)"]

  User -->|"HTTP request"| Traefik
  Traefik -->|"User Http Request"| Plugin
  Plugin -->|"User Http Request"| Origin
  Plugin -->|"ban / captcha"| User
  Traefik -->|"writes"| Logs
  Logs -->|"acquis / ingest"| Engine
  Engine -->|"decisions"| LAPI
  CAPI -->|"remote blocklists"| LAPI
  LAPI -->|"decision lookup"| Plugin
  Plugin -.->|"count this client"| Redis
  Plugin -.->|"this request?"| AppSec
  AppSec -.->|"allow / block"| Plugin
  Plugin -.->|"this request?"| ModSec
  ModSec -.->|"2xx allow / 3xx-4xx block"| Plugin
  ModSec -->|"error log"| Engine
```

Users are blocked based on:

- Remote decisions (threat intelligence)
- Local decisions from inspecting your Traefik access logs and identifying attack patterns
- Your own rules in the middleware ([`bouncerActionRules`](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/configuration.md#bounceractionrules))
- Optional AppSec WAF (`appsecEnabled`)
- Optional OWASP CRS sidecar with ModSecurity or Coraza (`modsecEnabled`), see [ModSecurity (OWASP CRS)](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/modsecurity.md)
- Optional rate limit shared through Redis (`rateLimitEnabled`), see [Limit how often a client calls a route](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/rate-limit.md)

This plugin only enforces decisions. It does not read logs; CrowdSec does that and produces the decisions.

To share one CrowdSec connection between routers, or to use several CrowdSec engines in one Traefik, see [Middleware architecture](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/middleware-architecture.md).

Each request goes through these checks in a fixed order, and the first one that answers ends it: see [How the middleware works](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-it-works.md). What each check does when its backend (LAPI, AppSec, the ModSecurity sidecar, Redis, the captcha provider) is down is in [When a dependency is down](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/failure-modes.md).

## Quick start

### Try it locally

The `docker-compose.yml` file of this repository starts Traefik with the plugin, CrowdSec, and two small web servers. It needs Docker with Compose. Clone the repository, set a LAPI key in that file ([Generate a LAPI key](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/connect-to-crowdsec.md#generate-a-lapi-key)), then run:

```bash
make run # or: docker compose up -d
```

Open <http://localhost:8000/foo>. It answers 403 until CrowdSec has started, because the plugin bans by default when LAPI does not answer; the first start takes longer, while CrowdSec downloads its collections. Then the page shows the request, with your address in `X-Real-Ip`. Ban that address (it replaces `YOUR_IP`) and reload:

```bash
docker exec crowdsec cscli decisions add --ip YOUR_IP -d 10m
```

The ban can take up to a minute to apply: this file uses the default `live` mode, which remembers a clean answer for 60 seconds. To undo it, run `docker exec crowdsec cscli decisions delete --ip YOUR_IP`.

### Add it to your Traefik

You need a CrowdSec engine that Traefik can reach, and a key for the plugin: `cscli bouncers add traefik` on that engine prints one. For CrowdSec to detect attacks on your sites, it must also read the Traefik access log: see [`acquis.yaml`](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/acquis.yaml) and [`docker-compose.yml`](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docker-compose.yml) in this repository.

Declare the plugin in the static configuration, and restart Traefik:

```yaml
experimental:
  plugins:
    bouncer:
      moduleName: github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin
      version: vX.Y.Z # a tag from https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/releases
```

Needs Traefik v3.8 or later: the plugin runs on Yaegi v2 (`runtimeVersion: v2` in its manifest). Tested with Traefik v3.8.3, the version the end-to-end tests run. The body read timeouts cut a stalled HTTP/1.1 body from Traefik v3.7.17: see [How fast the block arrives](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/streaming-request-bodies.md#how-fast-the-block-arrives).

Then define a middleware in the dynamic configuration and list it in the routers to protect. A router that does not list it is not protected. `stream` is the recommended mode:

```yaml
http:
  routers:
    my-router: # your router
      rule: Host(`app.example.com`)
      service: my-service
      middlewares:
        - crowdsec

  middlewares:
    crowdsec:
      plugin:
        bouncer:
          bouncerEnabled: true
          lapiEnabled: true
          lapiHost: crowdsec:8080
          lapiKey: FIXME-LAPI-KEY
          lapiMode: stream
```

To check it, run `cscli bouncers list` on the CrowdSec engine: the plugin's key shows a recent API pull. Then [test a ban](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/test-ban-or-captcha.md). If every request gets 403, the most likely cause is that the plugin cannot reach LAPI or that the key is wrong: look for `handleStreamTicker` in the Traefik log.

To add the WAF, set `appsecEnabled: true` and make CrowdSec listen for AppSec on `appsecHost` (default `crowdsec:7422`): see the [AppSec example](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/examples/appsec-enabled/README.md). While AppSec does not answer, requests go through uninspected by default. To add OWASP CRS, see [ModSecurity (OWASP CRS)](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/modsecurity.md). To limit request rates, see [Limit how often a client calls a route](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/rate-limit.md). To serve captchas, see [Captcha settings](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/configuration.md#captcha).

> [!WARNING]
> AppSec only receives the first 10 MB of a request body by default (`appsecBodyLimit`).

## Documentation

<a name="usage"></a><a name="variables"></a><a name="configuration"></a><a name="what-you-can-do"></a><a name="decisions"></a><a name="remediation"></a><a name="appsec"></a><a name="lapi-modes"></a><a name="cache"></a><a name="middleware-architecture"></a><a name="order-of-the-checks"></a><a name="modsecurity-owasp-crs"></a><a name="when-a-waf-is-down-failure-action-and-backoff"></a><a name="limit-how-often-a-client-calls-a-route"></a><a name="connections-on-a-router-with-no-backend"></a>

<!-- docs-site:skip -->
The full documentation is on the [documentation site](https://david-garcia-garcia.github.io/crowdsec-bouncer-traefik-plugin/), and its sources in [docs/](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/README.md).
<!-- /docs-site:skip -->

| I want to… | Read |
| ---------- | ---- |
| Understand how a request is checked: the legs, their order, who owns what | [How the middleware works](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-it-works.md) |
| Understand decisions, ban and captcha, AppSec, LAPI modes, metrics and cache | [Concepts](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/concepts.md) |
| Look up a setting | [Configuration reference](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/configuration.md) |
| Protect several routers or use several CrowdSec engines | [Middleware architecture](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/middleware-architecture.md) |
| Set up the LAPI key, client certificates or HTTPS | [Connect to CrowdSec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/connect-to-crowdsec.md) |
| Test a ban or a captcha | [Test a ban or a captcha](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/test-ban-or-captcha.md) |
| Run behind Cloudflare or another proxy | [Remediate the visitor, not the proxy](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/behind-proxy.md) |
| Know what happens when LAPI, AppSec, ModSecurity, Redis or the captcha provider is down | [When a dependency is down](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/failure-modes.md) |
| Choose what happens when CrowdSec is down | [CrowdSec down](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/crowdsec-down.md) |
| Add OWASP CRS next to AppSec | [ModSecurity (OWASP CRS)](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/modsecurity.md) |
| Limit how often a client calls a route | [Rate limit](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/rate-limit.md) |
| Keep captchas off API routes | [bypassCaptcha](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/captcha-off-api-routes.md) |
| See every other task | [How-to guides](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/README.md) |
| Run the tests or load the plugin from a checkout | [Development](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/development.md) |

## Examples

Runnable setups for Cloudflare, Redis, trusted IPs, a binary VM, TLS authentication, Kubernetes, standalone mode, AppSec, captcha, custom ban and captcha pages, country decisions, and an OWASP CRS sidecar with ModSecurity or Coraza: see the [list of examples](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/README.md#examples).
