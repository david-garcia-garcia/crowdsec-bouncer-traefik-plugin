# Example
## Behind another proxy service (ex: Cloudflare)

Behind a CDN or another reverse proxy, every connection reaches Traefik from the proxy's address. Traefik and the plugin must both be told to trust that proxy. Otherwise CrowdSec decisions are checked against the proxy's IP instead of the visitor's.

In this example a second Traefik container, named `cloudflare`, plays the front proxy:

```
client → cloudflare (port 80) → traefik with the plugin → whoami
```

The internal Traefik trusts the forwarded headers sent by `cloudflare`. This lets Traefik keep the client IP: see https://doc.traefik.io/traefik/routing/entrypoints/#forwarded-headers
```yaml
  - "--entrypoints.web.forwardedheaders.trustedips=10.200.21.5"
```

The middleware trusts the same IP:
```yaml
    - "traefik.http.middlewares.crowdsec.plugin.bouncer.bouncerForwardedHeadersTrustedIps=10.200.21.5"
```

By default the plugin reads the client IP from `X-Forwarded-For`. If your proxy uses another header, such as `CF-Connecting-IP`, set [`bouncerForwardedHeadersCustomName`](../../docs/configuration.md#bouncerforwardedheaderscustomname). For a real CDN, list the address ranges it publishes instead of one IP.

## Run it

You need Docker with Compose, `make`, and free ports 80, 90, 8080 and 9080. From the repository root:

```bash
make run_behindproxy
```

`docker-compose.yml` gives the `cloudflare` container the fixed address `10.200.21.5`, in the subnet `10.200.21.0/24`. If Docker reports that the subnet overlaps with another network, choose another one and change the address everywhere it appears in that file.

## Try it

```bash
curl -i http://localhost/foo
```

You should get a 200. On the first start, CrowdSec needs some time to download its collection, and requests get a 403 until it answers. `X-Real-Ip` in the response is the client IP, not the address of `cloudflare`.

Ban that client IP (replace `10.200.21.1`):

```bash
docker exec crowdsec cscli decisions add --ip 10.200.21.1 -d 10m
```

`http://localhost/foo` now returns 403. It can take up to 60 seconds, because in `live` mode the plugin keeps the previous answer for `lapiDefaultDecisionSeconds`. If it stays at 200, the plugin still sees the proxy's address: check the two trusted IPs.

## Stop it

```bash
docker compose -f examples/behind-proxy/docker-compose.yml down -v
```
