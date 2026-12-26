[Documentation](README.md) › Architecture

# Architecture

The plugin is one piece of a larger setup. It stops requests, but it does not detect attackers: CrowdSec does, by reading logs. This page shows every piece and what travels between them.

![Animated diagram. A visitor's request enters Traefik, where the plugin runs its checks in order: client IP, action rules, decisions, rate limit, AppSec and ModSec, then the application. CrowdSec reads the Traefik access log, the log of the CRS sidecar and the events of AppSec. Its log processor sends alerts to LAPI, which stores decisions, and the plugin downloads those decisions from LAPI.](../.assets/diagrams/architecture.svg)

- [Two paths: requests and logs](#two-paths-requests-and-logs)
- [The pieces](#the-pieces)
- [The connections](#the-connections)
- [The three log sources](#the-three-log-sources)
- [When a piece is missing or down](#when-a-piece-is-missing-or-down)
- [Where to go next](#where-to-go-next)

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
| **Redis** | Keeps the rate-limit counters, so that all Traefik replicas share them. | `rateLimitEnabled` |
| **Country lookup** | Your CDN, or a middleware before the plugin such as [traefik-geoblock](https://github.com/david-garcia-garcia/traefik-geoblock). It adds the country of the visitor to the request, in a header. The plugin does not geolocate. | Rules and decisions by country |
| **Captcha provider** | Shows the challenge to the visitor and confirms the answer to the plugin. | `captchaEnabled` |

LAPI, the log processor and AppSec are parts of the same CrowdSec program. With the `crowdsecurity/crowdsec` image they run in one container. They can also run apart, as in the [Kubernetes example](../examples/kubernetes/README.md).

The terms (decision, scope, remediation) are explained in [CrowdSec concepts](concepts.md).

## The connections

| From | To | What travels | Set in |
| ---- | -- | ------------ | ------ |
| Plugin | LAPI, port 8080 | Decisions, downloaded every 60 seconds in `stream` mode. The plugin also sends [usage metrics](concepts.md#lapi-metrics-reporting). | `lapiHost`, `lapiKey`, `lapiMode` |
| Plugin | AppSec, port 7422 | A copy of the request; the answer is allow, ban or captcha | `appsecHost`, `appsecKey`, and the `appsec` source in `acquis.yaml` |
| Plugin | CRS sidecar, port 8080 | A copy of the request; the answer is a status code | `modsecUrl` |
| Plugin | Redis, port 6379 | Rate-limit counters | `rateLimitRedisHost` |
| CDN or geoblock | Plugin | The country, in a request header | `headers` in `bouncerActionRules`, or `bouncerDecisionScopeHeaders` |
| Plugin | Captcha provider | The answer of the visitor, to verify it | `captchaProvider`, `captchaSiteKey`, `captchaSecretKey`, `captchaGateSecret` |
| **Traefik** | **Log processor** | **The access log, through a shared file** | `accessLog` in Traefik, a shared volume, and `acquis.yaml` |
| **CRS sidecar** | **Log processor** | **The rules each request matched, through the container log** | `acquis.yaml`, and the Docker socket in the CrowdSec container |
| AppSec | Log processor | An event for each request that matched a rule, inside CrowdSec | Nothing: the AppSec collections include the parser and the scenarios |
| Log processor | LAPI | Alerts, which LAPI turns into decisions | Nothing, in a single CrowdSec container |

No connection starts from CrowdSec towards the plugin: the plugin always asks. That is why a new ban takes up to [`lapiUpdateIntervalSeconds`](configuration.md#lapiupdateintervalseconds) to apply in `stream` mode. The other modes are in [LAPI modes](modes.md).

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

Each page builds on the one before:

1. [CrowdSec concepts](concepts.md): what a decision is, and what the visitor gets.
2. [How a request is checked](how-it-works.md): the checks inside the plugin, their order, and your own rules.
3. [LAPI modes](modes.md): how the decisions reach the plugin.
4. [Share connections between routers](middleware-architecture.md): only for more than one middleware.
5. [When a dependency is down](failure-modes.md): what visitors get when a piece fails.

To build it, follow [Set up the full stack](setup.md).
