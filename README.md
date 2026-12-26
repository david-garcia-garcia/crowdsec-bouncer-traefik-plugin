![GitHub](https://img.shields.io/github/license/david-garcia-garcia/crowdsec-bouncer-traefik-plugin)
![GitHub go.mod Go version](https://img.shields.io/github/go-mod/go-version/david-garcia-garcia/crowdsec-bouncer-traefik-plugin)
![GitHub tag (latest SemVer)](https://img.shields.io/github/v/tag/david-garcia-garcia/crowdsec-bouncer-traefik-plugin)
[![Build Status](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/workflows/main.yml/badge.svg)](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions)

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

It is a rewrite of [maxlerebourg/crowdsec-bouncer-traefik-plugin](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin): see [what changed](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/introduction.md#what-this-plugin-is).

## Quick start

You need a CrowdSec engine that Traefik can reach, and a key for the plugin: `cscli bouncers add traefik` prints one. To try everything on your machine first, see [Try it locally](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/introduction.md#try-it-locally).

Declare the plugin in the static configuration, and restart Traefik:

```yaml
experimental:
  plugins:
    bouncer:
      moduleName: github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin
      version: vX.Y.Z # a tag from https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/releases
```

Then define a middleware in the dynamic configuration, and list it in each router to protect:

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

`cscli bouncers list` then shows a recent API pull for the key. If every request gets 403, the most likely cause is that the plugin cannot reach LAPI or that the key is wrong.

> [!WARNING]
> Traefik runs catalog plugins with an interpreter, [Yaegi](https://github.com/traefik/yaegi), which costs CPU and memory on every request. In production, compile the plugin into Traefik, for example with [traefik-with-plugins](https://github.com/david-garcia-garcia/traefik-with-plugins). Measurements: [Yaegi vs compiled](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/yaegi-vs-compiled.md).

## Documentation

<a name="architecture-diagram"></a><a name="usage"></a><a name="variables"></a><a name="configuration"></a><a name="what-you-can-do"></a><a name="decisions"></a><a name="remediation"></a><a name="appsec"></a><a name="lapi-modes"></a><a name="cache"></a><a name="middleware-architecture"></a><a name="order-of-the-checks"></a><a name="modsecurity-owasp-crs"></a><a name="when-a-waf-is-down-failure-action-and-backoff"></a><a name="limit-how-often-a-client-calls-a-route"></a><a name="connections-on-a-router-with-no-backend"></a><a name="add-it-to-your-traefik"></a><a name="examples"></a>

Everything else is on the **[documentation site](https://david-garcia-garcia.github.io/crowdsec-bouncer-traefik-plugin/)**. Its sources are in [docs/](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/README.md).

- [Architecture](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/architecture.md): every piece, and how they connect.
- [Set up the full stack](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/setup.md): access log, AppSec, OWASP CRS, rate limit and captcha, one at a time.
- [Configuration reference](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/configuration.md): every setting.
- [How-to guides](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/README.md): behind a proxy, test a ban, read the verdict in logs…
- [Examples](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/README.md#examples): runnable Docker Compose setups.
- [Development](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/development.md): run the tests, or load the plugin from a checkout.
