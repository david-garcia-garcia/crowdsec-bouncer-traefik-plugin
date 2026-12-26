[Documentation](README.md) › Quick start

# Quick start

Two ways to start: run a demo on your machine, or add the plugin to a Traefik you already have.

- [Try it locally](#try-it-locally)
- [Add it to your Traefik](#add-it-to-your-traefik)
- [Before production](#before-production)

## Try it locally

The `docker-compose.yml` file of this repository starts Traefik with the plugin, CrowdSec, and two small web servers. It needs Docker with Compose. Clone the repository, set a LAPI key in that file ([Generate a LAPI key](connect-to-crowdsec.md#generate-a-lapi-key)), then run:

```bash
make run # or: docker compose up -d
```

Open <http://localhost:8000/foo>. It answers 403 until CrowdSec has started, because the plugin bans by default when LAPI does not answer; the first start takes longer, while CrowdSec downloads its collections. Then the page shows the request, with your address in `X-Real-Ip`. Ban that address (it replaces `YOUR_IP`) and reload:

```bash
docker exec crowdsec cscli decisions add --ip YOUR_IP -d 10m
```

The ban can take up to a minute to apply: this file uses the default `live` mode, which remembers a clean answer for 60 seconds. To undo it, run `docker exec crowdsec cscli decisions delete --ip YOUR_IP`.

## Add it to your Traefik

You need a CrowdSec engine that Traefik can reach, and a key for the plugin: `cscli bouncers add traefik` on that engine prints one. For CrowdSec to detect attacks on your sites, it must also read the Traefik access log: see [`acquis.yaml`](../acquis.yaml) and [`docker-compose.yml`](../docker-compose.yml) in this repository.

Declare the plugin in the static configuration, and restart Traefik:

```yaml
experimental:
  plugins:
    bouncer:
      moduleName: github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin
      version: vX.Y.Z # a tag from https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/releases
```

Needs Traefik v3.8 or later: the plugin runs on Yaegi v2 (`runtimeVersion: v2` in its manifest). Tested with Traefik v3.8.3, the version the end-to-end tests run. The body read timeouts cut a stalled HTTP/1.1 body from Traefik v3.7.17: see [How fast the block arrives](how-to/streaming-request-bodies.md#how-fast-the-block-arrives).

Then define a middleware in the dynamic configuration and list it in the routers to protect. A router that does not list it is not protected. `stream` is the recommended mode:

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

To check it, run `cscli bouncers list` on the CrowdSec engine: the plugin's key shows a recent API pull. Then [test a ban](how-to/test-ban-or-captcha.md). If every request gets 403, the most likely cause is that the plugin cannot reach LAPI or that the key is wrong: look for `handleStreamTicker` in the Traefik log.

To add the other pieces one at a time, with a check after each, follow [Set up the full stack](setup.md).

To add the WAF, set `appsecEnabled: true` and make CrowdSec listen for AppSec on `appsecHost` (default `crowdsec:7422`): see the [AppSec example](../examples/appsec-enabled/README.md). While AppSec does not answer, requests go through uninspected by default. To add OWASP CRS, see [ModSecurity (OWASP CRS)](modsecurity.md). To limit request rates, see [Limit how often a client calls a route](rate-limit.md). To serve captchas, see [Captcha settings](configuration.md#captcha).

> [!WARNING]
> AppSec only receives the first 10 MB of a request body by default (`appsecBodyLimit`).

## Before production

> [!WARNING]
>
> **Do not run middlewares as Yaegi plugins in production.**
>
> Traefik's catalog loads plugins with [Yaegi](https://github.com/traefik/yaegi), a Go interpreter. A middleware runs on every request, so the interpreter's cost lands on every request too: high CPU and memory use ([Traefik #12213](https://github.com/traefik/traefik/issues/12213)), and no useful profiling, because interpreted functions have no name in a Go profile ([Yaegi #1712](https://github.com/traefik/yaegi/pull/1712)). For real traffic, compile the middleware into the Traefik binary, for example with [traefik-with-plugins](https://github.com/david-garcia-garcia/traefik-with-plugins). Measurements: [Yaegi vs compiled](yaegi-vs-compiled.md).
