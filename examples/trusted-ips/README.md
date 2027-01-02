# Example
## Using Trusted IP (ex: LAN OR VPN) that won't get filtered by crowdsec

Clients listed in `bouncerClientTrustedIps` skip every check of the plugin: decisions, rate limit, AppSec and ModSecurity.

In this example a whoami container is protected by CrowdSec. You ban your own IP, then trust it and see that the ban no longer applies to you.

## Run it

You need Docker with Compose, `make`, and free ports 80 and 8080.

From the repository root:
```bash
make run_trustedips
```

## Ban your IP

```bash
curl -i http://localhost/foo
```
You should get a 200. On the first start, CrowdSec needs some time to download its collection, and requests get a 403 until it answers. `X-Real-Ip` in the response is your IP as the plugin sees it. With Docker it is usually the address of the Docker network gateway.

Add your IP to the ban list
```bash
docker exec crowdsec cscli decisions add --ip 10.0.10.30 -d 10m
```
> Replace *10.0.10.30* by your IP

You should get a 403 on http://localhost/foo. It can take up to 60 seconds, because in `live` mode the plugin keeps the previous answer for `lapiDefaultDecisionSeconds`.

## Trust your IP

Set the IPs that will not be filtered by the plugin
```yaml
    - "traefik.http.middlewares.crowdsec.plugin.bouncer.bouncerClientTrustedIps=10.0.10.30/32"
```

> Replace *10.0.10.30/32* by your IP or IP range, on both `whoami1` and `whoami2`. They define the same middleware, and Traefik drops it when the two definitions differ.

Run `make run_trustedips` again. You should get a 200 on http://localhost/foo even though your IP is still banned.

## Behind another proxy

This example has no proxy in front of Traefik. If you use one, its IP must be trusted for the forwarded headers, in the static configuration of Traefik (see https://doc.traefik.io/traefik/routing/entrypoints/#forwarded-headers) and in the middleware:
```yaml
  - "--entrypoints.web.forwardedheaders.trustedips=172.21.0.5"
```
```yaml
    - "traefik.http.middlewares.crowdsec.plugin.bouncer.bouncerForwardedHeadersTrustedIps=172.21.0.5"
```

`bouncerClientTrustedIps` is then compared with the visitor's IP, not the proxy's. See [examples/behind-proxy](../behind-proxy/README.md).

## Stop it

```bash
docker compose -f examples/trusted-ips/docker-compose.yml down -v
```
