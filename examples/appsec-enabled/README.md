# Example
## Enabling AppSec WAF feature from crowdsec

[AppSec](../../docs/concepts.md#appsec) is CrowdSec's WAF: it inspects each request and can block it before it reaches your application.

You mostly need to configure CrowdSec for this to work, by enabling virtual patching (rules that block known vulnerabilities) and configuring some custom rules.
In the example a whoami container is protected by crowdsec with virtual patching enabled:

- `docker-compose.yml` installs the `crowdsecurity/appsec-virtual-patching` and `crowdsecurity/appsec-generic-rules` collections.
- `acquis.yaml` makes CrowdSec listen for AppSec requests on port 7422.

The Traefik instance just needs to know where the AppSec engine is located
```yaml
  labels:
      
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.appsecEnabled=true"
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.appsecHost=crowdsec:7422"
```
AppSec uses the same API key as LAPI unless `appsecKey` is set.

You need Docker with Compose, `make`, and free ports 8000 and 8080. To play the demo environment run, from the repository root:
```bash
make run_appsec
```

Send a normal request to the whoami server:
```bash
curl -i http://localhost:8000/foo
```
You should get a 200. On the first start, CrowdSec needs some time to download its collections, and requests get a 403 until it answers.

Then check that a malicious request is blocked:
```bash
curl -i http://localhost:8000/foo/rpc2
```
You should get a 403 on http://localhost:8000/foo/rpc2

If you get a 200 there, the plugin cannot reach AppSec: by default an AppSec outage lets requests through (`bouncerAppsecFailureAction: passthrough`). Check `docker logs crowdsec` and `docker logs traefik`.

Stop it with:
```bash
docker compose -f examples/appsec-enabled/docker-compose.yml down -v
```

## Bot detection

CrowdSec 1.8 bot detection uses the same `appsecEnabled` / `appsecHost` labels, with no extra plugin key. This example runs CrowdSec 1.7.8, so change the image first. Install `crowdsecurity/appsec-bot-challenge` on the engine and list `crowdsecurity/appsec-bot-*` in the AppSec acquisition.

The challenge page calls URLs under `/crowdsec-internal/challenge/`, which the `/foo` router does not cover. Add a router for ``PathPrefix(`/crowdsec-internal/challenge`)`` with the same middleware. It can use the whoami service: the plugin never forwards that prefix to it. See [AppSec](../../docs/concepts.md#appsec).
