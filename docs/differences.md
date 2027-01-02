[Documentation](README.md) › Differences from the original plugin

# Differences from the original plugin

This plugin is a rewrite of [maxlerebourg/crowdsec-bouncer-traefik-plugin](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin), forked in September 2026 from version 1.7.1. "The original" on this page is that version. Later versions of it are not tracked here.

- [AI-first](#ai-first)
- [New checks](#new-checks)
- [CrowdSec decisions](#crowdsec-decisions)
- [AppSec](#appsec)
- [Captcha](#captcha)
- [Outages and load](#outages-and-load)
- [Several routers and engines](#several-routers-and-engines)
- [Diagnostics](#diagnostics)

## AI-first

The repository is set up for development with AI agents, with the specifications and tests that keep their changes in check:

- **OpenSpec specifications** of what the plugin does, kept with the code.
- **A knowledge base** in the repository, with the design of each part and the research behind it.
- **Intensive test coverage**: unit tests, which also run through Yaegi, a mock harness, and end-to-end tests against real Traefik, CrowdSec, ModSecurity, Coraza and Redis-compatible storage. See [Development](development.md).

## New checks

The original had two checks: CrowdSec decisions and AppSec.

- **OWASP CRS, with ModSecurity or Coraza.** `modsecEnabled` sends each request to a sidecar after AppSec, so one middleware is the whole edge WAF. See [ModSecurity (OWASP CRS)](modsecurity.md).
- **Rate limit shared across Traefik replicas.** Named buckets count in Redis. Each has its own request match (path, host, method, header, cookie) and its own key (client IP or network, header, cookie, query parameter, part of the path). A bucket can answer 429, show a captcha before the hard limit, or only log. See [Rate limit](rate-limit.md).
- **Your own rules, with `bouncerActionRules`.** Ban, show a captcha, or skip chosen checks by path, host, method, header or cookie, without a CrowdSec decision. For example, a captcha for a whole country. See [How a request is checked](rules.md#a-captcha-by-country).

## CrowdSec decisions

- **Ranges, countries, ASNs and custom scopes.** In `stream` mode the original matched single IPs only, and it had no country, ASN or custom scopes in any mode. See [Decisions](decisions.md#what-a-decision-is).
- **Soften a ban by origin.** `bouncerOriginBasedDecisionRemap` turns the bans of the community blocklist, or of one list, into a captcha or a pass, on one router. See [Show a community ban as a captcha](how-to/community-ban-as-captcha.md).
- **Choose which decisions to download.** `lapiOrigins`, `lapiScenariosContaining` and `lapiScenariosNotContaining` filter them by origin and scenario. See [`lapiOrigins`](configuration.md#lapiorigins).
- **Choose what an unknown decision type does.** `lapiRemediationFallback` bans, shows a captcha, or ignores it. See [`lapiRemediationFallback`](configuration.md#lapiremediationfallback).
- **The forwarded IP header is trusted only from listed proxies.** The original read it from any peer, so a client that reached Traefik directly could choose its own IP. See [Remediate the visitor, not the proxy](how-to/behind-proxy.md).

## AppSec

- **Bot detection.** The JavaScript challenge of CrowdSec 1.8 reaches the visitor, and its answer goes back to AppSec. See [AppSec](appsec.md).
- **Captcha and custom status codes from AppSec rules.** A rule can ask for a captcha, or for a status other than 403. The original answered every AppSec block with its own ban.
- **Bodies without `Content-Length` are inspected**, over HTTP/1.1, HTTP/2 and HTTP/3, on AppSec and on ModSecurity, under a read timeout. The original did not inspect them over HTTP/2 and HTTP/3: it blocked the request, or sent AppSec the headers only. See [Run streaming request bodies through the WAF legs](how-to/streaming-request-bodies.md).
- **Clients cannot forge AppSec fields.** Client headers named `X-Crowdsec-Appsec-*` reach neither AppSec nor the application.

## Captcha

- **More providers.** [reCAPTCHA Enterprise](recaptcha-enterprise.md), with checkbox and score keys, and EU CAPTCHA.
- **A solved captcha belongs to the browser by default, not to the IP.** It is kept in a signed cookie, optionally tied to the IP. [`captchaGateMode: ip`](captcha.md#cookie-or-ip) remembers the IP in Redis instead. The original remembered the IP on the server: one solve let in everyone behind that address, and several Traefik replicas needed Redis to share it.
- **Self-hosted captchas behind the protected router.** Visitors waiting for a captcha can load its script and challenge. The answer can also be checked with a JSON body, as [Cap](https://capjs.js.org/) expects. See [Captcha settings](configuration.md#captcha).
- **The visitor sees why a captcha failed**, with a code and a **Try again** button.
- **No captcha on API routes.** With a `bypassCaptcha` rule, a request that would get a captcha goes through. Bans still apply. See [Keep captchas off API routes](how-to/captcha-off-api-routes.md).

## Outages and load

- **Choose what visitors get during an outage: `ban`, `passthrough` or `captcha`**, separately for LAPI, its Redis cache, AppSec, ModSecurity and the rate limit. The original could only block or let through. See [When a dependency is down](failure-modes.md).
- **A backend that keeps failing is skipped for a while**, instead of making every request wait for its timeout. This covers AppSec, ModSecurity, LAPI in `live` and `none`, and the rate-limit Redis when requests wait for it.
- **`alone` mode starts when CAPI is down**, and retries after 60 seconds. In the original, the middleware did not load.
- **A timeout for each backend**, as a duration such as `500ms`. The original had one, in whole seconds, for all of them.
- **Limits on open connections** to LAPI, AppSec, ModSecurity and Redis, so that a burst waits in line instead of overloading them. See [Connections and load](connections.md).

## Several routers and engines

- **Several CrowdSec engines in one Traefik.** The original kept one decision stream and one cache for the whole Traefik process.
- **Shared connections.** One middleware connects, and other routers use the connection by name, each with its own trusted IPs, ban page, rules and outage behavior. See [Share connections between routers](middleware-architecture.md).
- **Configuration reloads apply.** A new LAPI host, key, mode or interval takes effect when Traefik reloads. The original kept the first decision stream until Traefik restarted. Connections that did not change stay open. See [Connections across reloads](middleware-architecture.md#connections-across-reloads).

## Diagnostics

- **A verdict header that says why.** `a=ban,r=lapi,o=CAPI` gives the action, the check and the origin, also for rules, rate-limit buckets and outages. The original sent only `ban` or `captcha`. See [See the verdict in access logs](how-to/verdict-in-access-logs.md).
- **Detailed metrics in CrowdSec.** Requests processed, requests and estimated bytes blocked per origin and per blocklist, and active decisions. The original reported one total of blocked requests. See [CrowdSec metrics](how-to/metrics.md).
- **One request id everywhere.** The id on the ban page is also the one in the AppSec logs of CrowdSec. See [Put a request id on the ban page](how-to/request-id-on-ban-page.md).
- **A `TRACE` log level**, with the steps of each request.
- **Published measurements** of [Yaegi against a compiled plugin](yaegi-vs-compiled.md) and of [what each check costs](cost-per-check.md).
