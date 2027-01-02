# Example
## Adding a custom ban page

Traefik can return a custom HTML ban page along with the 403 HTTP response code.  
This is useful because without `bouncerBanFilePath` a ban has an empty body: some browsers (Firefox for instance) show a blank page, and it is easy to mistake a server/reverse-proxy error with a ban from Crowdsec.  

### Traefik configuration


```yaml
  labels:
      # Define ban file path
      - "traefik.http.middlewares.crowdsec.plugin.bouncer.bouncerBanFilePath=/ban.html"
```

The ban file must be present in the Traefik container (bind mounted or added during a custom build).  
It is not directly accessible from Traefik even when importing the plugin, so [download](https://raw.githubusercontent.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/master/ban.html) it locally to expose it to Traefik.

```yaml 
  ...
  traefik:
    image: "traefik:v3.8.3"
    volumes:
      - './ban.html:/ban.html'
  ...
```

## Example navigation

You need Docker with Compose, `make`, and free ports 8000 and 8080. To play the demo environment run, from the repository root:
```bash
make run_custom_ban_page
```

Send a normal request to the whoami server:
```bash
curl -i http://localhost:8000/foo
```

You should get a 200. On the first start, CrowdSec needs some time to download its collection, and requests get a 403 until it answers. `X-Real-Ip` in the response is your IP as the plugin sees it. With Docker it is usually the address of the Docker network gateway.

Ban your own IP (replace `10.0.0.20` by that IP)

```bash
docker exec crowdsec cscli decisions add --ip 10.0.0.20 -d 4h --type ban
```
![image decision ban](image_decision_ban.png)

Open http://localhost:8000/foo in a browser to see the custom ban page, with status 403. It can take up to 60 seconds, because in `live` mode the plugin keeps the previous answer for `lapiDefaultDecisionSeconds`.

If the 403 has an empty body, look for `crowdsec bouncer ban template unavailable` in `docker logs traefik`: the plugin cannot read or parse the file. The file is read at startup, so restart Traefik after you change it (`docker restart traefik`).

Stop the demo environment:
```bash
docker compose -f examples/custom-ban-page/docker-compose.yml down -v
```

## Another thing to note
The `ban.html` of this example is static. In the html of the ban page, you can use:  
- {{ .ClientIP }} to display the IP used to ban the request.  
- {{ .Domain }} the request host.  
- {{ .RemediationReason }} that convert on runtime into why the ban page is served. It's an enum with "APPSEC", "LAPI", "MODSEC", "RATE_LIMIT", "TECHNICAL_ISSUE" and it is useful to help user understand why the request is blocked.  
- {{ .TraceID }} value of the request header named by `bouncerTraceHeadersCustomName` (for example X-Request-ID). Omitted unless that value is letters, digits, `_`, `.`, `:`, `-`, length 1–200. Use it only when that setting is set: otherwise the page shows `<no value>`.
```html
<script>var remediation = "{{ .RemediationReason }}"</script>
<script>var clientIp = "{{ .ClientIP }}"</script>
<!-- TraceID is omitted unless the inbound header is A-Z a-z 0-9 _ . : - and length 1–200. -->
<script>var traceID = "{{ .TraceID }}"</script>
```
With the above tweak and some other js, you can customize your ban page on runtime. See also [Put a request id on the ban page](../../docs/how-to/request-id-on-ban-page.md).
