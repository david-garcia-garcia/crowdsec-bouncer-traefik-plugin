[![Latest release](https://img.shields.io/github/v/release/david-garcia-garcia/crowdsec-bouncer-traefik-plugin)](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/releases)
[![Traefik tested: v3.8.3](https://img.shields.io/badge/Traefik_tested-v3.8.3-24a1c1?logo=traefikproxy&logoColor=white)](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/quick-start.md#before-production)
[![Build](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/workflows/main.yml/badge.svg?branch=master)](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/workflows/main.yml)
[![E2E tests](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/workflows/e2e.yml/badge.svg?branch=master)](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/workflows/e2e.yml)
[![Documentation](https://img.shields.io/badge/docs-website-4f46e5)](https://david-garcia-garcia.github.io/crowdsec-bouncer-traefik-plugin/)
[![Go version](https://img.shields.io/github/go-mod/go-version/david-garcia-garcia/crowdsec-bouncer-traefik-plugin)](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/go.mod)
[![License](https://img.shields.io/github/license/david-garcia-garcia/crowdsec-bouncer-traefik-plugin)](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/LICENSE)

# Crowdsec Bouncer Traefik plugin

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

A CrowdSec bouncer for Traefik. For every request it lets the visitor through, bans them, or shows them a captcha, based on:

- **CrowdSec decisions**: community blocklists and your own detections, by IP, range, country or ASN.
- **CrowdSec AppSec**, the WAF of CrowdSec, with bot detection.
- **OWASP CRS**, in a ModSecurity or Coraza sidecar.
- **A rate limit** shared by every Traefik replica through Redis.
- **Your own rules**, by path, host, method, header or cookie.

[![Animated diagram. The plugin runs its checks inside Traefik. CrowdSec reads the Traefik access log, the CRS sidecar log and the AppSec events, and stores decisions in LAPI, which the plugin enforces.](https://raw.githubusercontent.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/master/.assets/diagrams/architecture.svg)](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/architecture.md)

It is a rewrite of [maxlerebourg/crowdsec-bouncer-traefik-plugin](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin): see [what changed](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/differences.md).

## Quick start

**[Quick start](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/quick-start.md)**: [try it locally](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/quick-start.md#try-it-locally) with Docker Compose, or [add it to your Traefik](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/quick-start.md#add-it-to-your-traefik). For production, read [Before production](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/quick-start.md#before-production) first.

## Documentation

<a name="architecture-diagram"></a><a name="usage"></a><a name="variables"></a><a name="configuration"></a><a name="what-you-can-do"></a><a name="decisions"></a><a name="remediation"></a><a name="appsec"></a><a name="lapi-modes"></a><a name="cache"></a><a name="middleware-architecture"></a><a name="order-of-the-checks"></a><a name="modsecurity-owasp-crs"></a><a name="when-a-waf-is-down-failure-action-and-backoff"></a><a name="limit-how-often-a-client-calls-a-route"></a><a name="connections-on-a-router-with-no-backend"></a><a name="add-it-to-your-traefik"></a><a name="examples"></a>

Everything else is on the **[documentation site](https://david-garcia-garcia.github.io/crowdsec-bouncer-traefik-plugin/)**. Its sources are in [docs/](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/README.md).

- [Architecture](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/architecture.md): every piece, and how they connect.
- [Set up the full stack](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/setup.md): access log, AppSec, OWASP CRS, rate limit and captcha, one at a time.
- [Configuration reference](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/configuration.md): every setting.
- [How-to guides](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/README.md): behind a proxy, test a ban, read the verdict in logs…
- [Examples](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/README.md#examples): runnable Docker Compose setups.
- [Development](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/development.md): run the tests, or load the plugin from a checkout.
