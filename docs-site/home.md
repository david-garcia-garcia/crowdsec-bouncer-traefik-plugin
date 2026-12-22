---
title: Home
hide:
  - navigation
  - toc
---

<div class="hero" markdown>

<p class="hero__eyebrow">Traefik middleware plugin</p>

# CrowdSec Bouncer for Traefik

<p class="hero__lead">For every request, let the visitor through, ban them, or show them a captcha, based on CrowdSec decisions, the CrowdSec AppSec WAF, an optional OWASP CRS sidecar and a rate limit shared across replicas.</p>

<div class="hero__actions" markdown>
[Get started](introduction.md#quick-start){ .md-button .md-button--primary }
[Configuration reference](configuration.md){ .md-button }
</div>

</div>

## What it does

<div class="grid cards" markdown>

-   :lucide-shield-ban:{ .lg } **CrowdSec decisions**

    ---

    Community blocklists and your own CrowdSec detections, matched on IP, IP range, country, ASN or a custom scope.

    [:lucide-arrow-right: Concepts](concepts.md)

-   :lucide-scan-search:{ .lg } **A WAF in the same middleware**

    ---

    The CrowdSec AppSec WAF, plus an optional OWASP CRS sidecar running ModSecurity, in one middleware.

    [:lucide-arrow-right: ModSecurity (OWASP CRS)](modsecurity.md)

-   :lucide-bot:{ .lg } **Captchas**

    ---

    hCaptcha, reCAPTCHA (classic and Enterprise), Turnstile, EU CAPTCHA or your own widget. A solved captcha is remembered with a signed cookie.

    [:lucide-arrow-right: Captcha settings](configuration.md#captcha)

-   :lucide-gauge:{ .lg } **Rate limit across replicas**

    ---

    Named buckets with their own match and key, counted in Redis so every Traefik replica sees the same total.

    [:lucide-arrow-right: Rate limit](rate-limit.md)

-   :lucide-unplug:{ .lg } **You choose the outage behavior**

    ---

    Ban, let through, or show a captcha when LAPI, AppSec or the ModSecurity sidecar cannot answer.

    [:lucide-arrow-right: When a dependency is down](failure-modes.md)

-   :lucide-file-search:{ .lg } **Know why a request was blocked**

    ---

    A verdict header with the action, the reason and the decision origin, ready for your access logs.

    [:lucide-arrow-right: Verdict in access logs](how-to/verdict-in-access-logs.md)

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
