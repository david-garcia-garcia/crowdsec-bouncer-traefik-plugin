# Example
## Standalone mode, without a local CrowdSec

In `alone` mode the plugin downloads the community blocklist directly from the CrowdSec Central API (CAPI). There is no CrowdSec container, so nothing reads your logs, and AppSec is not available. Use it to block known bad IPs without running CrowdSec.

You need Docker with Compose, free ports 80 and 8080, and outbound access to `api.crowdsec.net`.

#### Generate CAPI credentials (only for `alone` mode)
You need to create CrowdSec API credentials for the CAPI.
You can follow the documentation here: https://docs.crowdsec.net/docs/central_api/intro

```bash
LOGIN=...
PASSWORD=...
curl -X POST "https://api.crowdsec.net/v2/watchers" -H "accept: application/json" -H "Content-Type: application/json" -d "{ \"password\": \"$PASSWORD\",  \"machine_id\": \"$LOGIN\"}"
```

These CAPI credentials must be set in your docker-compose.yml or in your config files. In the `docker-compose.yml` of this example, replace the two `FIXME` values.
```yaml
...
whoami-foo:
  labels:
    - "traefik.http.middlewares.crowdsec.plugin.bouncer.bouncerEnabled=true"
    - "traefik.http.middlewares.crowdsec.plugin.bouncer.lapiEnabled=true"
    - "traefik.http.middlewares.crowdsec.plugin.bouncer.lapiMode=alone"
    - "traefik.http.middlewares.crowdsec.plugin.bouncer.lapiCapiMachineId=LOGIN"
    - "traefik.http.middlewares.crowdsec.plugin.bouncer.lapiCapiPassword=PASSWORD"
    - "traefik.http.middlewares.crowdsec.plugin.bouncer.lapiCapiScenarios=crowdsecurity/http-generic-bf,crowdsecurity/http-xss-probing,..."
```

You can then run all the containers, from the repository root:
```bash
docker compose -f examples/standalone-mode/docker-compose.yml up -d
```

#### Check that it works

```bash
curl -i http://localhost/foo
```

You should get a 200, and the Traefik log contains `crowdsec lapi instance started` and no `handleStreamTicker` warning. With `logLevel: DEBUG`, `handleStreamCache:updated` shows how many decisions were loaded (`new`):
```bash
docker logs traefik
```

A 403 usually means the blocklist could not be downloaded: after a failed first download, the plugin bans every client without a known decision (`bouncerLapiFailureAction`). While the first download is running, requests pass. With wrong credentials the log contains `startStream:getToken`. The plugin tries again after 60 seconds. Once loaded, the list is refreshed every 2 hours.

#### Stop it

```bash
docker compose -f examples/standalone-mode/docker-compose.yml down -v
```
