[Documentation](README.md) › How a request is checked

# How a request is checked

What the plugin does with each request: the order of the checks, what the visitor gets, and the request body. Each check has its own page: [your own rules](rules.md), [CrowdSec decisions](decisions.md), [rate limit](rate-limit.md), [AppSec](appsec.md), [ModSecurity](modsecurity.md) and [captcha](captcha.md).

- [Order of the checks](#order-of-the-checks)
- [Legs](#legs)
- [What the visitor gets](#what-the-visitor-gets)
- [The request body](#the-request-body)

## Order of the checks

On each request the middleware runs these steps in order. The first step that answers (ban page, captcha page, 429, or an error status) ends the request: later steps do not run and your application is not called.

1. **Client IP.** The address comes from the [trusted proxy settings](how-to/behind-proxy.md). If it cannot be read, the answer is HTTP 502. An address in [`bouncerClientTrustedIps`](how-to/trusted-ips.md) goes straight to your application: none of the steps below run.
2. **`ban` action rule.** A matching [`bouncerActionRules`](configuration.md#bounceractionrules) row with `ban` answers here, before CrowdSec is asked. One with [`stage: afterLapi`](rules.md#ban-before-or-after-crowdsec) answers between steps 3 and 4 instead.
3. **LAPI decision.** A ban or captcha decision for the client IP, a range that contains it, or a mapped header scope.
4. **Rate limit.** The buckets of the [rate limit](rate-limit.md). A client that step 3 already banned or challenged is not counted.
5. **AppSec, then the captcha of a `captcha` action rule.** With a `captcha` rule, AppSec is asked first; when it lets the request through, the client gets the captcha page, or goes on if it already solved one. The rule's captcha replaces a captcha or a challenge that AppSec asks for; an AppSec ban still applies.
6. **ModSecurity sidecar.** See [ModSecurity (OWASP CRS)](modsecurity.md).
7. **Your application.**

Steps 1 and 2 need no backend. Steps 3 to 6 are the [legs](#legs); each one that cannot reach its backend handles that on its own, as described in [When a dependency is down](failure-modes.md).

A step the router does not use (no LAPI, rate-limit, AppSec, or ModSec instance name) is skipped. <a name="your-own-rules-a-captcha-by-country"></a>Some [action rules](rules.md#rules-that-skip-a-check) skip single steps.

## Legs

A **leg** is one check that needs something outside Traefik: a CrowdSec service, a sidecar, or Redis. The plugin has five:

| Leg | What it checks | Backend | Page |
| --- | -------------- | ------- | ---- |
| LAPI | CrowdSec decisions for the client IP, a range that contains it, or a mapped header scope (country, AS, …) | CrowdSec LAPI, or CAPI in `alone` mode, plus an optional Redis cache | [Decisions](decisions.md#what-a-decision-is), [LAPI modes](decisions.md#lapi-modes) |
| Rate limit | How many requests a client, a token or a tenant sent to the route | Redis | [Rate limit](rate-limit.md) |
| AppSec | The request itself, with CrowdSec's WAF | CrowdSec AppSec | [AppSec](appsec.md) |
| ModSec | The request itself, with OWASP CRS | A CRS sidecar running ModSecurity or Coraza | [ModSecurity (OWASP CRS)](modsecurity.md) |
| Captcha | Whether the visitor solved a captcha | The captcha provider (hCaptcha, Turnstile, …) | [Captcha](captcha.md) |

The captcha is not a step of its own. It is how the other legs, and `captcha` action rules, serve a captcha: a CrowdSec captcha decision, a `captcha` rate-limit bucket, an AppSec `captcha` answer, or a failure action set to `captcha`.

Everything that needs no backend runs on the router itself, without a leg: reading the client IP, trusted IPs, [`bouncerActionRules`](configuration.md#bounceractionrules), the ban page, the status code, and the response headers.

Which middleware opens each connection, and how routers share it, is in [Share connections between routers](middleware-architecture.md).

## What the visitor gets

What the visitor gets for each CrowdSec remediation ([CrowdSec bouncers](https://docs.crowdsec.net/u/bouncers/intro)):

| Remediation | What the user gets |
| ----------- | ------------------ |
| `ban`       | A ban page (or an empty body) with status `bouncerRemediationStatusCode` (default 403). An AppSec ban keeps the `http_status` CrowdSec sends instead: 403 by default, 429 for a `RateLimit()` block, or the code set with `user_blocked_http_code` or `SetReturnCode()`. |
| `captcha`   | A captcha page. Once solved, the visitor is redirected back to the page they asked for and is not challenged again for `captchaGracePeriodSeconds` (default 24 hours). See [examples/captcha](../examples/captcha/README.md). |

For the ban page, mount [`ban.html`](../ban.html) in the Traefik container and set `bouncerBanFilePath`; without it, a ban has an empty body. The captcha page is in [Captcha](captcha.md#set-it-up).

## The request body

AppSec and ModSec read the request body, once between them; the rate limit only peeks at it:

- **AppSec** reads the body of POST, PUT, PATCH and DELETE requests holds at most [`appsecBodyLimit`](configuration.md#appsecbodylimit) bytes of it in memory (10 MB by default), and sends those.
- **ModSec** holds the whole body in memory up to [`modsecBodyLimit`](configuration.md#modsecbodylimit) (8 MiB by default) and answers HTTP 413 above it. When AppSec already read the whole body, ModSec reuses those bytes.
- **The rate limit** looks at the first 64 KiB of a body only to recognise a posted captcha form, and only when it may answer with a captcha (see [Rate limit](rate-limit.md)). The request waits until that part has arrived or the body ends; no plugin timeout applies, only the entry point `readTimeout`.

Your application receives the same bytes, whole, whatever the limits, also when it starts its response before it has read the whole body (measured over HTTP/1.1 and HTTP/2, not HTTP/3). A client that disconnects while its body is read, or before the WAF has answered, gets HTTP 499 and the verdict header `a=error,r=client-disconnected`. An upload cut by the entry point `readTimeout` gets `a=error,r=server-read-timeout`, with HTTP 499 on HTTP/1.1 (what Traefik usually answers without the plugin) and HTTP 400 on HTTP/2. A body that cannot be read for another reason gets HTTP 400 and `a=error,r=client-body-read`. None is a ban, and none applies a failure action.

A body without `Content-Length` (HTTP/1.1 chunked, or HTTP/2 and HTTP/3 without the header) is read like any other, so leaving out `Content-Length` does not skip inspection on either WAF. Each WAF reads it under its own total deadline, [`appsecBodyReadTimeout`](configuration.md#appsecbodyreadtimeout) and [`modsecBodyReadTimeout`](configuration.md#modsecbodyreadtimeout) (`30s` by default). A body that does not arrive in time gets HTTP 400 and `a=error,r=body-read-timeout`, whatever the failure action says. A body with a `Content-Length` has no plugin deadline; Traefik's entry point `readTimeout` still applies. For gRPC streams and other bodies that never end, see [Run streaming request bodies through the WAF legs](how-to/streaming-request-bodies.md).
