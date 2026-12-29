[Documentation](README.md) › Architecture

# Architecture

The plugin is one piece of a larger setup. It stops requests, but it does not detect attackers: CrowdSec does, by reading logs. This page shows every piece and what travels between them.

![Animated diagram. A visitor's request enters Traefik, where the plugin runs its checks in order: client IP, action rules, decisions, rate limit, AppSec and ModSec, then the application. CrowdSec reads the Traefik access log, the log of the CRS sidecar and the events of AppSec. Its log processor sends alerts to LAPI, which stores decisions, and the plugin downloads those decisions from LAPI.](../.assets/diagrams/architecture.svg)

- [What CrowdSec is](#what-crowdsec-is)
- [Two paths: requests and logs](#two-paths-requests-and-logs)
- [The pieces](#the-pieces)
- [The connections](#the-connections)
- [The three log sources](#the-three-log-sources)
- [When a piece is missing or down](#when-a-piece-is-missing-or-down)
- [Where to go next](#where-to-go-next)

## What CrowdSec is

[CrowdSec](https://www.crowdsec.net/) finds attackers by reading your logs, and shares what its users report: the community blocklist holds the IPs that are widely reported and validated as malicious. This plugin enforces the result on your sites.

A few CrowdSec terms used in this documentation:

- **LAPI** (Local API): the CrowdSec service that stores decisions ("ban this IP for 4 hours"). This plugin reads decisions from it.
- **CAPI** (Central API): CrowdSec's cloud service that distributes the community blocklist.
- **AppSec**: CrowdSec's WAF component. It inspects a single request and answers allow, ban, captcha or a challenge page.
- **ModSec**: an optional container next to Traefik (a sidecar) that runs ModSecurity or Coraza with the OWASP Core Rule Set (CRS), a second WAF separate from CrowdSec AppSec. See [ModSecurity (OWASP CRS)](modsecurity.md).
- **Bouncer**: a component that enforces decisions. This plugin is a bouncer.

## Two paths: requests and logs

**The request path is immediate.** Each request goes through the checks of the plugin, from left to right. The first check that blocks answers the visitor, and the ones after it do not run. The full order is in [Order of the checks](how-it-works.md#order-of-the-checks).

**The log path takes a little longer.** Traefik and the CRS sidecar write logs. CrowdSec reads them, and when an IP behaves like an attacker it stores a decision, for example "ban this IP for 4 hours". The plugin downloads the decision, and from then on that IP is stopped at the decisions check.

The two paths meet in LAPI. Without the log path, the plugin still enforces the community blocklist, your manual bans and the WAFs, but **an attack on your own site never becomes a ban**.

## The pieces

| Piece | What it does | Needed for |
| ----- | ------------ | ---------- |
| **Traefik** | Receives the requests, runs the plugin, and writes the access log. | Always |
| **This plugin** | Runs the checks and answers the visitor: ban page, captcha, 429, or on to the application. It reads no logs. | Always |
| **LAPI** | The CrowdSec service that stores the decisions. The plugin reads them from here. | Decisions |
| **Log processor** | The part of CrowdSec that reads logs. Parsers understand each line, scenarios recognise an attack, and each alert goes to LAPI. | Bans from your own traffic |
| **AppSec** | The WAF of CrowdSec. It inspects a copy of the request while the visitor waits. | `appsecEnabled` |
| **CAPI** | The CrowdSec cloud service that sends the community blocklist to LAPI. | The community blocklist |
| **CRS sidecar** | A container with the OWASP Core Rule Set, on ModSecurity or Coraza. It inspects a copy of the request, and writes the rules it matched to its log. | `modsecEnabled` |
| **Redis** | Keeps the rate-limit counters, so that all Traefik replicas share them. Optionally, also the decision cache in `live` mode, and the IPs that solved a captcha. | `rateLimitEnabled`, `lapiRedisEnabled`, `captchaGateMode: ip` |
| **Country lookup** | Your CDN, or a middleware before the plugin such as [traefik-geoblock](https://github.com/david-garcia-garcia/traefik-geoblock). It adds the country of the visitor to the request, in a header. The plugin does not geolocate. | Rules and decisions by country |
| **Captcha provider** | Shows the challenge to the visitor and confirms the answer to the plugin. | `captchaEnabled` |

LAPI, the log processor and AppSec are parts of the same CrowdSec program. With the `crowdsecurity/crowdsec` image they run in one container. They can also run apart, as in the [Kubernetes example](../examples/kubernetes/README.md).

What a decision is, and who it can apply to, is in [CrowdSec decisions](decisions.md#what-a-decision-is).

## The connections

| From | To | What travels | Set in |
| ---- | -- | ------------ | ------ |
| Plugin | LAPI, port 8080 | Decisions, downloaded every 60 seconds in `stream` mode. The plugin also sends [usage metrics](how-to/metrics.md). | `lapiHost`, `lapiKey`, `lapiMode` |
| Plugin | AppSec, port 7422 | A copy of the request; the answer is allow, ban, captcha or a challenge page | `appsecHost`, `appsecKey`, and the `appsec` source in `acquis.yaml` |
| Plugin | CRS sidecar, port 8080 | A copy of the request; the answer is a status code | `modsecUrl` |
| Plugin | Redis, port 6379 | Rate-limit counters; the decision cache and the solved captchas by IP, if enabled | `rateLimitRedisHost`, `lapiRedisHost`, `captchaRedisHost` |
| CDN or geoblock | Plugin | The country, in a request header | `headers` in `bouncerActionRules`, or `bouncerDecisionScopeHeaders` |
| Plugin | Captcha provider | The answer of the visitor, to verify it | `captchaProvider`, `captchaSiteKey`, `captchaSecretKey`, `captchaGateSecret` |
| **Traefik** | **Log processor** | **The access log, through a shared file** | `accessLog` in Traefik, a shared volume, and `acquis.yaml` |
| **CRS sidecar** | **Log processor** | **The rules each request matched, through the container log** | `acquis.yaml`, and the Docker socket in the CrowdSec container |
| AppSec | Log processor | An event for each request that matched a rule, inside CrowdSec | Nothing: the AppSec collections include the parser and the scenarios |
| Log processor | LAPI | Alerts, which LAPI turns into decisions | Nothing, in a single CrowdSec container |

No connection starts from CrowdSec towards the plugin: the plugin always asks. That is why a new ban takes up to [`lapiUpdateIntervalSeconds`](configuration.md#lapiupdateintervalseconds) to apply in `stream` mode. The other modes are in [LAPI modes](decisions.md#lapi-modes).

## The three log sources

Each source needs two things on the CrowdSec side: an entry in `acquis.yaml`, which says where to read, and a **collection**, which holds the parser and the scenarios. An entry without its collection reads lines that nobody understands.

| Source | Entry in `acquis.yaml` | Collection | What becomes a ban |
| ------ | ---------------------- | ---------- | ------------------ |
| Traefik access log | `type: traefik` | `crowdsecurity/traefik` | A pattern over several requests: scans, path probing, known bad user agents… |
| AppSec | `source: appsec` | `crowdsecurity/appsec-virtual-patching`, `crowdsecurity/appsec-generic-rules` | Two different rules hit by the same IP in a short time |
| CRS sidecar, Apache or nginx | `type: modsecurity` | `crowdsecurity/modsecurity` | One match of a critical rule |
| CRS sidecar, Coraza | `type: caddy` | `barnoux/caddy-coraza` | One request that CRS blocked by its score |

The last column describes the scenarios these collections install by default.

The configuration of each source is in [Set up the full stack](setup.md#the-access-log).

## When a piece is missing or down

- **A check with no backend set up** does not run. The others work the same.
- **LAPI, AppSec, the sidecar or Redis is down.** You choose what visitors get, per piece: see [When a dependency is down](failure-modes.md).
- **The log path is broken** (the volume, `acquis.yaml` or the collection). Nothing fails and the plugin logs no error: requests go on, and new attackers are not banned. Only `cscli metrics show acquisition` tells.

## Where to go next

1. [How a request is checked](how-it-works.md): the checks inside the plugin, their order, and what the visitor gets.
2. The page of each check: [your own rules](rules.md), [CrowdSec decisions](decisions.md), [rate limit](rate-limit.md), [AppSec](appsec.md), [ModSecurity (OWASP CRS)](modsecurity.md) and the [captcha](captcha.md).
3. [Share connections between routers](middleware-architecture.md): only for more than one middleware.
4. [When a dependency is down](failure-modes.md): what visitors get when a piece fails.

To build it, follow [Set up the full stack](setup.md).
