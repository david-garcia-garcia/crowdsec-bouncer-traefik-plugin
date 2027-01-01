[Documentation](README.md) › Set up the full stack

# Set up the full stack

The order to connect every piece of the [architecture](architecture.md), with a check after each step. Stop at the step you need: each one works without the ones after it.

- [The steps](#the-steps)
- [The access log](#the-access-log)
- [AppSec](#appsec)
- [The CRS sidecar log](#the-crs-sidecar-log)
- [The same client IP everywhere](#the-same-client-ip-everywhere)

## The steps

For a stack that already has steps 1 to 4 connected, start from [examples/modsecurity](../examples/modsecurity/README.md).

**1. Decisions: Traefik, the plugin and LAPI.** Follow [Add it to your Traefik](quick-start.md#add-it-to-your-traefik), with `lapiMode: stream`.

*Check:* `cscli bouncers list` shows a recent pull for the key, and [a test ban](how-to/test-ban-or-captcha.md) blocks you.

**2. The access log.** Add the three blocks of [Traefik access log](#the-access-log). From here on, CrowdSec bans the IPs that attack your site.

*Check:* open a few pages, then run `cscli metrics show acquisition`. The `access.log` source shows lines read **and lines parsed**. If they are read but not parsed, the collection is missing or `type` is wrong.

**3. AppSec.** Add the [AppSec entry](#appsec) and the two AppSec collections to CrowdSec, and set `appsecEnabled: true` on the middleware. Details in [AppSec](appsec.md).

*Check:* a request for `/.env` gets a 403.

**4. The CRS sidecar.** Start the container and set `modsecEnabled: true` and `modsecUrl`, as in [ModSecurity (OWASP CRS)](modsecurity.md#set-it-up). Once it is tuned, add its [log](#the-crs-sidecar-log) to CrowdSec.

*Check:* `/?file=../../etc/passwd` gets a 403, and `cscli metrics show acquisition` shows a `docker:waf` source with lines parsed.

**5. The rate limit.** Add Redis, then set `rateLimitEnabled: true` and your buckets: see [Rate limit](rate-limit.md).

*Check:* go over a limit and get a 429.

**6. The captcha.** Set `captchaEnabled: true` with the keys of your provider and a `captchaGateSecret`, and mount `captcha.html`: see [Captcha](captcha.md). CrowdSec bans by default: a [profile](../examples/captcha/README.md) asks for a captcha instead.

*Check:* [test a captcha](how-to/test-ban-or-captcha.md).

To see which check blocked a request, set [`bouncerRemediationHeadersCustomName`](how-to/verdict-in-access-logs.md): the header says `r=rules`, `r=lapi`, `r=ratelimit`, `r=appsec` or `r=modsec`.

## The access log

This source, like the other two, needs an entry in `acquis.yaml` and a collection: see [The three log sources](architecture.md#the-three-log-sources).

The access log is the only source that sees every request, also on routers without the plugin, so it finds what no single request shows: a scan or a brute-force attempt. The requests the plugin blocks are in it too.

Traefik does not write it by default. Turn it on, and write it to a folder that CrowdSec can read:

```yaml
# Traefik static configuration
accessLog:
  filePath: /var/log/traefik/access.log
  format: json
  fields:
    headers:
      names:
        User-Agent: keep # some scenarios need it, and Traefik drops it by default
```

```yaml
# docker-compose.yml: both containers mount the same volume
services:
  traefik:
    volumes:
      - traefik-logs:/var/log/traefik
  crowdsec:
    environment:
      COLLECTIONS: "crowdsecurity/traefik"
    volumes:
      - traefik-logs:/var/log/traefik:ro
      - ./acquis.yaml:/etc/crowdsec/acquis.yaml:ro
volumes:
  traefik-logs:
```

```yaml
# acquis.yaml
filenames:
  - /var/log/traefik/access.log
labels:
  type: traefik
```

With several Traefik replicas, CrowdSec has to read the access log of each one.

## AppSec

AppSec blocks a request on its own, before any ban exists. Every blocked request is also an event for the log processor, so an IP that keeps trying is banned for all your sites. The entry in `acquis.yaml` opens the port the plugin calls:

```yaml
# acquis.yaml
listen_addr: 0.0.0.0:7422
appsec_config: crowdsecurity/appsec-default
name: appsec
source: appsec
labels:
  type: appsec
```

On a busy site, add `routines` with the number of CPUs of CrowdSec: it inspects one request at a time by default. See [Compare the WAFs under load](waf-comparison.md#crowdsec-appsec).

## The CRS sidecar log

The sidecar answers the plugin with a status code only. The reason is in its log, and CrowdSec can read it from Docker:

```yaml
# acquis.yaml
source: docker
container_name:
  - waf
labels:
  type: modsecurity # caddy for Coraza
```

Mount `/var/run/docker.sock` read-only in the CrowdSec container. Access to that socket gives control over Docker, also when it is mounted read-only.

Each flavour has one condition for CrowdSec to understand its log:

- **Apache** needs the `ErrorLogFormat` of the [example vhost](../examples/modsecurity/crs-apache/httpd-vhosts.conf).
- **nginx** needs `LOGLEVEL=info`. With the default, CrowdSec reads the log and never bans.
- **Coraza** needs its own collection, and the [example Caddyfile](../examples/modsecurity/crs-caddy/Caddyfile), which logs in JSON.

> [!WARNING]
> With `crowdsecurity/modsecurity`, a single false positive on a critical rule bans a real visitor. [Tune CRS](modsecurity.md#tune-crs) on your traffic before you add this source.

## The same client IP everywhere

A ban works only if the IP that CrowdSec reads in a log is the IP the plugin sees. Behind Cloudflare, a load balancer or another proxy, set the real client IP in **three** places:

| Where | Setting | If it is missing |
| ----- | ------- | ---------------- |
| The plugin | `bouncerForwardedHeadersTrustedIps` and `bouncerForwardedHeadersCustomName`: see [Remediate the visitor, not the proxy](how-to/behind-proxy.md) | Bans on visitors never match |
| The Traefik access log | `forwardedHeaders.trustedIPs` on the entry point: Traefik logs the client from `X-Forwarded-For`, and removes that header when it does not trust the proxy | CrowdSec bans the proxy, and with it every visitor |
| The CRS sidecar | The header the sidecar reads the client IP from: see [All flavours](modsecurity.md#all-flavours) | CrowdSec bans the proxy, or Traefik |

*Check:* the address in `cscli alerts list` is the address of a visitor, never the one of your proxy.
