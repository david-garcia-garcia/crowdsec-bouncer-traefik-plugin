[Documentation](README.md) › Introduction

# Introduction

## What this plugin is

A CrowdSec bouncer for Traefik. For every request it decides, based on CrowdSec, whether to let the visitor through, ban them, or show them a captcha. Decisions come from community blocklists, your own CrowdSec detections, and (optionally) the CrowdSec AppSec WAF. It can also inspect the same request with an OWASP CRS sidecar running ModSecurity or Coraza (`modsecEnabled`).

It is a rewrite of [maxlerebourg/crowdsec-bouncer-traefik-plugin](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin). See [what changed](differences.md).

> [!TIP]
>
> **Traefik Security**
>
> The basic middlewares you need to secure your Traefik ingress:
>
> - 🌍 **Geoblock**: [david-garcia-garcia/traefik-geoblock](https://github.com/david-garcia-garcia/traefik-geoblock) - Block or allow requests based on IP geolocation
> - 🛡️ **CrowdSec**: [david-garcia-garcia/crowdsec-bouncer-traefik-plugin](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin) - This plugin: CrowdSec decisions, AppSec, captcha, OWASP CRS, and a [rate limit](rate-limit.md) shared by every Traefik replica

## What it looks like

The captcha page that ships with the plugin: the site name, a verify-you-are-human prompt, and the provider widget (hCaptcha, reCAPTCHA, reCAPTCHA Enterprise, Turnstile, EU CAPTCHA, or your own).

![Built-in captcha page: the site name, a verify-you-are-human prompt, and the provider widget](../.assets/captcha.png)

What the plugin blocked, reported back to CrowdSec per decision origin and shown in the CrowdSec Console:

![CrowdSec Console: requests dropped per origin](../.assets/dashboard_origins.jpg)

The Console also shows the estimated bytes dropped per origin:

![CrowdSec Console: estimated bytes dropped per origin](../.assets/dashboard_bytes.jpg)

## What CrowdSec is

<img src="https://docs.crowdsec.net/img/crowdsec_logo.png" alt="CrowdSec" height="80">

> [CrowdSec](https://www.crowdsec.net/) is an open-source and collaborative IPS (Intrusion Prevention System) and a security suite.
> We leverage local behavior analysis and crowd power to build the largest CTI network in the world.

CrowdSec also provides the community blocklist: IPs that are widely reported and validated as malicious across the CrowdSec network. LAPI, CAPI, AppSec and the other CrowdSec terms are explained in [CrowdSec concepts](architecture.md#what-crowdsec-is).

## How it fits together

The plugin checks each request inside Traefik. CrowdSec reads the logs, detects attackers and stores the decisions that the plugin enforces. [Architecture](architecture.md) shows every piece and how they connect, in an animated diagram.

Users are blocked based on:

- Remote decisions (threat intelligence)
- Local decisions from inspecting your Traefik access logs and identifying attack patterns
- Your own rules in the middleware ([`bouncerActionRules`](configuration.md#bounceractionrules))
- Optional AppSec WAF (`appsecEnabled`)
- Optional OWASP CRS sidecar with ModSecurity or Coraza (`modsecEnabled`), see [ModSecurity (OWASP CRS)](modsecurity.md)
- Optional rate limit shared through Redis (`rateLimitEnabled`), see [Limit how often a client calls a route](rate-limit.md)

This plugin only enforces decisions. It does not read logs; CrowdSec does that and produces the decisions.

To share one CrowdSec connection between routers, or to use several CrowdSec engines in one Traefik, see [Share connections between routers](middleware-architecture.md).

Each request goes through these checks in a fixed order, and the first one that answers ends it: see [How a request is checked](how-it-works.md). What each check does when its backend (LAPI, AppSec, the ModSecurity sidecar, Redis, the captcha provider) is down is in [When a dependency is down](failure-modes.md).

## Quick start

[Quick start](quick-start.md) runs a demo on your machine, or adds the plugin to your Traefik.

## Where to go next

- [Architecture](architecture.md), to understand the pieces.
- [Set up the full stack](setup.md), to connect them one at a time.
- [How-to guides](how-to/README.md), for one task.
- [All the pages and examples](README.md).
