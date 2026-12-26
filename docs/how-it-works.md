[Documentation](README.md) › How a request is checked

# How a request is checked

What the plugin does with each request: the checks, the order they run in, your own rules, and the request body.

- [Order of the checks](#order-of-the-checks)
- [Legs](#legs)
- [Your own rules: a captcha by country](#your-own-rules-a-captcha-by-country)
- [The request body](#the-request-body)

## Order of the checks

On each request the middleware runs these steps in order. The first step that answers (ban page, captcha page, 429, or an error status) ends the request: later steps do not run and your application is not called.

1. **Client IP.** The address comes from the [trusted proxy settings](how-to/behind-proxy.md). If it cannot be read, the answer is HTTP 502. An address in [`bouncerClientTrustedIps`](how-to/trusted-ips.md) goes straight to your application: none of the steps below run.
2. **`ban` action rule.** A matching [`bouncerActionRules`](configuration.md#bounceractionrules) row with `ban` answers here, before CrowdSec is asked.
3. **LAPI decision.** A ban or captcha decision for the client IP, a range that contains it, or a mapped header scope.
4. **Rate limit.** The buckets of the [rate limit](rate-limit.md). A client that step 3 already banned or challenged is not counted.
5. **AppSec, then the captcha of a `captcha` action rule.** With a `captcha` rule, AppSec is asked first; when it lets the request through, the client gets the captcha page, or goes on if it already solved one.
6. **ModSecurity sidecar.** See [ModSecurity (OWASP CRS)](modsecurity.md).
7. **Your application.**

Steps 1 and 2 need no backend. Steps 3 to 6 are the [legs](#legs); each one that cannot reach its backend handles that on its own, as described in [When a dependency is down](failure-modes.md).

A step the router does not use (no LAPI, rate-limit, AppSec, or ModSec instance name) is skipped. Action rules skip single steps:

| Action | LAPI | Rate limit | AppSec | ModSec |
| ------ | ---- | ---------- | ------ | ------ |
| `bypass` | skipped | runs | skipped | skipped |
| `bypassLapi` | skipped | runs | runs | runs |
| `bypassRateLimit` | runs | skipped | runs | runs |
| `bypassAppsec` | runs | runs | skipped | runs |
| `bypassModsec` | runs | runs | runs | skipped |

`bypassCaptcha` skips no step: it only stops this router from answering with a captcha (see [Keep captchas off API routes](how-to/captcha-off-api-routes.md)). Under `/crowdsec-internal/challenge/` a `bypass` or `bypassAppsec` rule does not skip AppSec (see [AppSec](concepts.md#appsec)). A rule with a `path` skips nothing when the request path can be read more than one way (see [BouncerActionRules](configuration.md#bounceractionrules)).

## Legs

A **leg** is one check that needs something outside Traefik: a CrowdSec service, a sidecar, or Redis. The plugin has five:

| Leg | What it checks | Backend | Page |
| --- | -------------- | ------- | ---- |
| LAPI | CrowdSec decisions for the client IP, a range that contains it, or a mapped header scope (country, AS, …) | CrowdSec LAPI, or CAPI in `alone` mode, plus an optional Redis cache | [Decisions](concepts.md#decisions), [LAPI modes](modes.md) |
| Rate limit | How many requests a client, a token or a tenant sent to the route | Redis | [Rate limit](rate-limit.md) |
| AppSec | The request itself, with CrowdSec's WAF | CrowdSec AppSec | [AppSec](concepts.md#appsec) |
| ModSec | The request itself, with OWASP CRS | A CRS sidecar running ModSecurity or Coraza | [ModSecurity (OWASP CRS)](modsecurity.md) |
| Captcha | Whether the visitor solved a captcha | The captcha provider (hCaptcha, Turnstile, …) | [Remediation](concepts.md#remediation) |

The captcha is not a step of its own. It is how the other legs, and `captcha` action rules, serve a captcha: a CrowdSec captcha decision, a `captcha` rate-limit bucket, an AppSec `captcha` answer, or a failure action set to `captcha`.

Everything that needs no backend runs on the router itself, without a leg: reading the client IP, trusted IPs, [`bouncerActionRules`](configuration.md#bounceractionrules), the ban page, the status code, and the response headers.

Which middleware opens each connection, and how routers share it, is in [Share connections between routers](middleware-architecture.md).

## Your own rules: a captcha by country

Not every ban or captcha comes from CrowdSec. [`bouncerActionRules`](configuration.md#bounceractionrules) forces one on the requests that match a country, a path, a host, a method, a header or a cookie. The rule is part of the middleware configuration: it needs no logs and no LAPI, and it never expires.

This one shows a captcha to every visitor from three countries, behind Cloudflare:

```yaml
bouncerActionRules:
  - name: captcha-some-countries
    headers:
      CF-IPCountry: "^(CN|RU|KP)$"
    action: [captcha]
```

It needs two pieces:

- **The country, in a header.** Cloudflare sends `CF-IPCountry`. Without a CDN, put [traefik-geoblock](https://github.com/david-garcia-garcia/traefik-geoblock) before the plugin, as in the [geoenrich example](../examples/geoenrich-decisions/README.md), and match `X-IPCountry`. Visitors must not be able to set the header themselves: anyone who reaches Traefik without passing through the CDN could choose their country.
- **A captcha on the same middleware** ([step 6 of the setup](setup.md#the-steps)). Without one, the visitor gets a ban instead.

The other checks still run. A CrowdSec ban wins over the captcha, and AppSec inspects the request first, so an attack is blocked and not challenged. After solving the captcha, the visitor is not asked again for [`captchaGracePeriodSeconds`](configuration.md#captchagraceperiodseconds). With `action: [ban]`, the rule answers at once and no other check runs.

CrowdSec can also hold the decision for a country. Choose by who has to control it:

| | Rule in the plugin | Decision in CrowdSec |
| - | ------------------ | -------------------- |
| Where | `bouncerActionRules` | `cscli decisions add --scope Country --value FR --type captcha -d 24h` |
| Lasts | As long as it is in the configuration | Until it expires or is deleted |
| Applies to | The routers that use the middleware | Every router that maps the country header |
| Can combine | Country with path, host, method, headers and cookies | Country only |
| Set up | The rule | [Match a country or an ASN](how-to/country-or-asn.md) |

*Check:* open the site from one of those countries, or [force a captcha with a test header](how-to/test-ban-or-captcha.md). The verdict header says `a=captcha,r=rules`.

## The request body

AppSec and ModSec read the request body, once between them; the rate limit only peeks at it:

- **AppSec** reads the body of POST, PUT, PATCH and DELETE requests and sends at most [`appsecBodyLimit`](configuration.md#appsecbodylimit) bytes of it (10 MB by default).
- **ModSec** holds the whole body in memory up to [`modsecBodyLimit`](configuration.md#modsecbodylimit) (8 MiB by default) and answers HTTP 413 above it. When AppSec already read the whole body, ModSec reuses those bytes.
- **The rate limit** looks at the first 64 KiB of a body only to recognise a posted captcha form, and only when it may answer with a captcha (see [Rate limit](rate-limit.md)).

Your application receives the same bytes, whole, whatever the limits, also when it starts its response before it has read the whole body (measured over HTTP/1.1 and HTTP/2, not HTTP/3). A client that disconnects while its body is read gets nothing and the verdict header `a=error,r=client-disconnected`; a body that cannot be read while the client is still there gets HTTP 400 and `a=error,r=client-body-read`. Neither is a ban, and neither applies a failure action.

A body without `Content-Length` (HTTP/1.1 chunked, or HTTP/2 and HTTP/3 without the header) is read like any other, so leaving out `Content-Length` does not skip inspection on either WAF. Each WAF reads it under its own total deadline, [`appsecBodyReadTimeout`](configuration.md#appsecbodyreadtimeout) and [`modsecBodyReadTimeout`](configuration.md#modsecbodyreadtimeout) (`30s` by default). A body that does not arrive in time gets HTTP 400 and `a=error,r=body-read-timeout`, whatever the failure action says. A body with a `Content-Length` has no plugin deadline; Traefik's entry point `readTimeout` still applies. For gRPC streams and other bodies that never end, see [Run streaming request bodies through the WAF legs](how-to/streaming-request-bodies.md).
