---
title: Home
hide:
  - navigation
  - toc
---

<div class="hero" markdown>

<img class="hero__logo" src="assets/logo.svg" alt="" width="160" height="160">

<p class="hero__eyebrow">Traefik middleware plugin</p>

# CrowdSec Bouncer for Traefik

<p class="hero__lead">For every request, let the visitor through, ban them, or show them a captcha, based on CrowdSec decisions, the CrowdSec AppSec WAF, an optional OWASP CRS sidecar and a rate limit shared across replicas.</p>

<div class="hero__actions" markdown>
[Get started](introduction.md#quick-start){ .md-button .md-button--primary }
[Configuration reference](configuration.md){ .md-button }
</div>

</div>

## One middleware, eight components

<p class="section-lead">Turn on only the components a router needs. They share one request path, one captcha and one verdict header.</p>

<div class="grid cards components" markdown>

-   :lucide-shield-ban:{ .lg } **CrowdSec IPS**

    ---

    Block known attackers before they reach the application.

    - Community blocklist, subscribed blocklists and your own CrowdSec detections.
    - Match by IP, IP range, country, ASN or a custom scope.
    - In `stream` mode, decisions are checked in memory, with no call to CrowdSec per request.
    - Turn a ban into a captcha or a pass, per origin and per router.

    <p class="component__setting">Turn on with <code>lapiEnabled</code></p>

    [:lucide-arrow-right: Decisions](concepts.md#decisions)

-   :lucide-scan-search:{ .lg } **CrowdSec AppSec WAF**

    ---

    Inspect each request, not only the address it comes from.

    - Virtual patching, with support for existing ModSecurity rules.
    - Bot detection with a JavaScript challenge (CrowdSec 1.8+).
    - Bodies sent without `Content-Length` are inspected too.
    - Works with or without the decision lookup.

    <p class="component__setting">Turn on with <code>appsecEnabled</code></p>

    [:lucide-arrow-right: AppSec](concepts.md#appsec)

-   :lucide-brick-wall-shield:{ .lg } **ModSecurity or Coraza OWASP CRS WAF**

    ---

    <p class="component__logos"><img src="assets/logos/modsecurity.png" alt="ModSecurity" width="1616" height="422"><img src="assets/logos/coraza.png" alt="Coraza" width="890" height="241"></p>

    The OWASP Core Rule Set in a sidecar, on the engine you choose: ModSecurity or Coraza.

    - Your own paranoia level, anomaly threshold, rules and exclusions.
    - Runs after AppSec on the same router; the body is read once for both.
    - CrowdSec can read the sidecar log and ban the addresses that attack.

    <p class="component__setting">Turn on with <code>modsecEnabled</code></p>

    [:lucide-arrow-right: ModSecurity (OWASP CRS)](modsecurity.md)

-   :lucide-bot:{ .lg } **Wide captcha support**

    ---

    Challenge a doubtful visitor instead of banning them, with the provider you choose.

    <p class="pills"><span>hCaptcha</span><span>reCAPTCHA</span><span>reCAPTCHA Enterprise</span><span>Turnstile</span><span>EU CAPTCHA</span><span>Custom or self-hosted</span></p>

    - Use it for a CrowdSec decision, an AppSec rule, a rate limit, a permanent rule or an outage.
    - A solved captcha is kept in a signed cookie on the browser, so one solve does not open the whole IP.
    - Keep captchas off API routes that cannot solve them.

    <p class="component__setting">Turn on with <code>captchaEnabled</code></p>

    [:lucide-arrow-right: Captcha settings](configuration.md#captcha)

-   :lucide-gauge:{ .lg } **Distributed rate limit**

    ---

    Configurable buckets, counted in Redis across every Traefik replica.

    - Match on path, host, method, header or cookie.
    - Count per IP, network, header, cookie, query parameter or part of the path, alone or combined.
    - Over the limit: answer 429, show a captcha first, or only log.
    - Sliding window, or token bucket with bursts.

    <p class="component__setting">Turn on with <code>rateLimitEnabled</code></p>

    [:lucide-arrow-right: Rate limit](rate-limit.md)

-   :lucide-unplug:{ .lg } **Configurable outage and resiliency**

    ---

    Decide what visitors get when a security backend stops answering.

    - `ban`, `passthrough` or `captcha`, set separately for LAPI, AppSec, ModSecurity and Redis.
    - Different per router for LAPI and the WAFs: open on the public site, closed on the admin.
    - A WAF that keeps failing is skipped for a cooldown instead of slowing every request.

    <p class="component__setting">Set with <code>bouncer…FailureAction</code> and <code>bouncer…BackOffAction</code></p>

    [:lucide-arrow-right: When a dependency is down](failure-modes.md)

-   :lucide-file-search:{ .lg } **Detailed diagnostics**

    ---

    Trace a blocked request back to its cause.

    - A verdict header with the action, the reason and the origin: `a=ban,r=lapi,o=CAPI`.
    - Blocked requests and estimated bytes per blocklist, WAF, rule and bucket, in `cscli metrics` and the CrowdSec Console.
    - One request id on the ban page, in access logs and in AppSec logs.

    <p class="component__setting">Set with <code>bouncerRemediationHeadersCustomName</code></p>

    [:lucide-arrow-right: Verdict in access logs](how-to/verdict-in-access-logs.md)

-   :lucide-list-filter:{ .lg } **Permanent rules**

    ---

    Rules that always apply, with no CrowdSec decision needed.

    - Ban or show a captcha by country, using a country header from your CDN or proxy.
    - Match on path, host, method, header or cookie.
    - Skip one check, or several, for health checks, uploads or internal hosts.

    <p class="component__setting">Set with <code>bouncerActionRules</code></p>

    [:lucide-arrow-right: bouncerActionRules](configuration.md#bounceractionrules)

</div>

## Where to go next

<div class="grid cards next" markdown>

-   :lucide-rocket:{ .lg } **[Quick start](introduction.md#quick-start)**

    Declare the plugin and add a first middleware.

-   :lucide-book-open:{ .lg } **[How the middleware works](how-it-works.md)**

    The legs, the order of the checks, what is shared between routers.

-   :lucide-sliders-horizontal:{ .lg } **[Configuration reference](configuration.md)**

    Every setting, grouped by what it configures.

-   :lucide-list-checks:{ .lg } **[How-to guides](how-to/index.md)**

    Test a ban, run behind a proxy, keep captchas off API routes…

</div>
