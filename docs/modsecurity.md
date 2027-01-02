[Documentation](README.md) › ModSecurity (OWASP CRS)

# ModSecurity (OWASP CRS)

Optional. Next to CrowdSec AppSec, the plugin can send each request to an [OWASP CRS](https://coreruleset.org/) container that runs [ModSecurity](https://modsecurity.org/) or [Coraza](https://coraza.io/): the **sidecar**. Use it when you want a full `SecRule` engine and CRS tuning (paranoia level, anomaly threshold, your own `SecRule`s and exclusions) at the edge. Decisions, AppSec, captcha, and CRS then live in one middleware; you do not need a second WAF plugin. The sidecar comes in three flavours, Apache with ModSecurity v2, nginx with ModSecurity v3, and Caddy with Coraza; the three work, and [their logs differ](#read-why-a-request-was-blocked). A complete, runnable setup of each is in [examples/modsecurity](../examples/modsecurity/README.md) (`make run_modsecurity`, `make run_modsecurity_nginx` and `make run_modsecurity_coraza`).

The settings are named `modsec*` whichever engine the sidecar runs: the plugin only sends it a copy of the request and reads the status it answers.

## How the ModSec leg works

![Animated diagram. The plugin looks up the decision in the CrowdSec LAPI, sends a copy of the request to CrowdSec AppSec, then a copy to the CRS sidecar, and sends the original request to the application if every check allowed it. The error log of the sidecar, with the rule id, message, URI and client IP, goes to CrowdSec, which stores bans in LAPI for IPs that attack.](../.assets/diagrams/modsecurity.svg)

The checks run in that order, and the first one that blocks answers: a request AppSec blocks never reaches the sidecar. When the router applies a [rate limit](rate-limit.md), it runs between steps 1 and 2. `bouncerClientTrustedIps` skips all of them. `bypassModsec` in [BouncerActionRules](configuration.md#bounceractionrules) skips only the sidecar; `bypass` skips LAPI, AppSec, and the sidecar, not the rate limit. The full order is in [Order of the checks](how-it-works.md#order-of-the-checks).

The sidecar only inspects. After the CRS request phases (headers and body), it answers HTTP 200 itself; it never proxies to your application. The plugin reads its status:

| Sidecar answer | What the plugin does | Verdict header |
| --- | --- | --- |
| 2xx | Continues to your application. | `a=pass`, with `ms=ok` |
| 3xx or 4xx | Blocks. The visitor gets the sidecar's response: its status, its page, and its headers except hop-by-hop ones and `Server`. When the sidecar sends no `Cache-Control`, the response carries `Cache-Control: no-cache, no-store`, so a cache in front of Traefik does not store the block. Redirects are not followed. | `a=ban,r=modsec` |
| 5xx, timeout, or unreachable | No verdict: applies `bouncerModsecFailureAction`, or `bouncerModsecBackOffAction` while the backoff gate skips the sidecar (see [When a WAF is down](failure-modes.md#when-a-waf-is-down-failure-action-and-backoff)). | `a=ban,r=modsec-failure`, `a=captcha,r=modsec-failure`, `a=ban,r=modsec-backoff`, `a=captcha,r=modsec-backoff`, or `a=pass` with `passthrough`. Always with `ms=fail` and its cause in `ms-r` (`down` or `http-<code>`), or with `ms=backoff` |
| Not called: body over `modsecBodyLimit` | HTTP 413 with `Cache-Control: no-cache, no-store`. | `a=error,r=body-too-large` |
| Not called: a body without `Content-Length` that does not arrive within `modsecBodyReadTimeout` | HTTP 400 with `Cache-Control: no-cache, no-store`, whatever `bouncerModsecFailureAction` says. | `a=error,r=body-read-timeout` |

To see what CRS would block without blocking it, for example while you tune it, set [`bouncerModsecObserveOnly: true`](configuration.md#bouncermodsecobserveonly) on the router: the verdict header says `a=ban,r=modsec` and ends with `m=observe`, and the request goes on to your application. When CrowdSec reads the log of the sidecar, it can still ban the visitor for what CRS finds (see [Observe before enforcing](how-to/observe-before-enforcing.md)).

Request bodies:

- The plugin holds the body in memory, up to `modsecBodyLimit` (8 MiB by default), sends it to the sidecar with its `Content-Length`, and hands the same bytes to your application.
- With AppSec on the same router, the body is read once and shared. `appsecBodyLimit` still cuts what AppSec sees; `modsecBodyLimit` rejects a larger body with 413.
- A body without `Content-Length` (HTTP/1.1 chunked, or HTTP/2 and HTTP/3 without the header) is read and sent to the sidecar like any other, so leaving out `Content-Length` never skips CRS. It must arrive within [`modsecBodyReadTimeout`](configuration.md#modsecbodyreadtimeout) (`30s` by default), or the request gets HTTP 400. A gRPC stream or another body that never ends is always blocked: exclude its route with a `bypassModsec` rule (see [Run streaming request bodies through the WAF legs](how-to/streaming-request-bodies.md)).
- WebSocket handshakes are inspected like any GET. After an allow, the upgraded connection goes straight to your application.

The plugin itself has no list of methods that may carry a body. CRS decides: a body on `GET` or `HEAD` is blocked by rules 920170 and 920171 at paranoia level 1, and you can add your own rule for other methods (see [Tune CRS](#tune-crs)).

## What to expect (speed)

The cost of a request depends on what it carries, and not in the same way in the three sidecars. Requests per second with 4 CPUs and 32 clients:

| Sidecar | GET | 10 KB form, 8 fields | 10 KB form, 80 fields | 100 KB file upload |
| --- | --- | --- | --- | --- |
| Coraza | ~7,100 | ~120 | ~110 | ~3,100 |
| nginx | ~1,800 | ~520 | ~80 | ~770 |
| Apache, Debian image | ~2,200 | ~350 | ~70 | ~1,300 |
| Apache, Alpine image | ~1,200 | ~130 | ~13 | ~380 |

In nginx and Apache, many fields are what costs. In Coraza, it is the amount of text. Why, how each one behaves with many requests at once, and how to size it: [Compare the WAFs under load](waf-comparison.md).

Response time of the three sidecars with the images and files of the example, CRS 4.25.3 at paranoia level 1 (median of 15 requests, one at a time, each on a new connection, on a developer machine; the body is a JSON list of small objects, so it has many fields):

| Sidecar | GET | POST 1 KB | POST 10 KB | POST 40 KB | POST 100 KB |
| --- | --- | --- | --- | --- | --- |
| Apache, Alpine image | 4 ms | 20 ms | 85 ms | 309 ms | 716 ms |
| nginx | 6 ms | 8 ms | 58 ms | 164 ms | 375 ms |
| Coraza | 1 ms | 6 ms | 38 ms | 141 ms | 377 ms |

These are response times without load.

Every inspected request costs one more HTTP round trip from Traefik to the sidecar. Large bodies cost much more: on the e2e stack, CRS at paranoia level 1 on Apache took about 0.04 s for a 10 KB JSON body and about 3.3 s for a 100 KB one. So:

- Keep `modsecBodyLimit` close to what your application really accepts.
- Keep [`modsecHttpTimeout`](configuration.md#modsechttptimeout) (`10s` by default) above the time CRS needs for your largest body. A timeout is a failure, and with the default `bouncerModsecFailureAction: passthrough` the request then reaches your application without a CRS verdict. Set `ban` where that is not acceptable.
- Skip upload endpoints with `bypassModsec` if CRS adds nothing there.

## Choose the sidecar: Apache, nginx or Coraza

The three run the same CRS rules and give the plugin the same answers. Apache and nginx are flavours of the `owasp/modsecurity-crs` image; Coraza is the Caddy flavour of [`ghcr.io/coreruleset/coraza-crs`](https://github.com/coreruleset/coraza-crs-docker), from the same CRS project.

| | Apache | nginx | Coraza |
| --- | --- | --- | --- |
| Engine | ModSecurity v2 (2.9), a module of Apache | ModSecurity v3 (libmodsecurity), through a connector | Coraza v3, written in Go, a module of Caddy |
| Image the example pins | `4.25.3-apache-alpine-202612220412-lts` | `4.25.3-nginx-alpine-202612220412-lts` | `4.25.3-caddy-alpine-202612230412` |
| Speed ([measured](#what-to-expect-speed)) | Good with long texts. Use the Debian image under load | Good with long texts, the slowest for `GET` | The fastest for `GET`, small forms and file uploads, the slowest with long texts |
| How it answers 200 | A `RewriteRule` in the same server | An internal server on a loopback port | A `respond` in the same server |
| Matching rules in the log | Always | Only with `LOGLEVEL=info` | Always, with the Caddyfile of the example |
| CrowdSec collection for its log | `crowdsecurity/modsecurity` | `crowdsecurity/modsecurity` | `barnoux/caddy-coraza`, from the community |
| Setup file | [crs-apache/httpd-vhosts.conf](../examples/modsecurity/crs-apache/httpd-vhosts.conf) | [crs-nginx/inspect-only.conf](../examples/modsecurity/crs-nginx/inspect-only.conf) | [crs-caddy/Caddyfile](../examples/modsecurity/crs-caddy/Caddyfile) |

It depends on what your visitors send:

- **Take Coraza** when most requests are pages, small forms and file uploads. It has the shortest setup file. Give it a memory limit.
- **Take nginx** when visitors send long texts, such as articles or HTML from an editor, or when memory is short. A small request can wait for a slow one that is in the same worker.
- **Take Apache** when you already run ModSecurity v2 rules: neither ModSecurity v3 nor Coraza supports every v2 directive. Under load, use the Debian image (`4.25.3-apache-202612220412-lts`), which takes the same setup file and answers up to 5 times more than the Alpine one.

The numbers and the settings behind this: [Compare the WAFs under load](waf-comparison.md).

CrowdSec AppSec runs on Coraza too, and can load CRS. A separate sidecar gives CRS its own container, tuning and failure action.

## Set it up

Steps 1 and 2 depend on the flavour. The middleware is the same for the three.

### Apache

**1. The inspect-only vhost.** Mount [examples/modsecurity/crs-apache/httpd-vhosts.conf](../examples/modsecurity/crs-apache/httpd-vhosts.conf) over `/usr/local/apache2/conf/extra/httpd-vhosts.conf`. The lines that matter:

```apache
# Client IP in the ModSecurity logs: Traefik sends the visitor's address in X-Real-IP.
# Set here because the image default is X-Forwarded-For.
RemoteIPHeader X-Real-IP
RemoteIPInternalProxy ${REMOTEIP_INT_PROXY}

# Without these, Apache answers the tiny 200 with 304 or 416,
# and the plugin treats any 3xx or 4xx as a block.
RequestHeader unset Range early
RequestHeader unset If-Range early
RequestHeader unset If-Modified-Since early
RequestHeader unset If-None-Match early

# The answer after CRS allowed the request. No ProxyPass.
<Location />
    RewriteEngine On
    RewriteRule .* - [R=200,L]
    ErrorDocument 200 "OK"
    ProxyPass !
</Location>

# Two spaces after the client field, which the CrowdSec parser needs.
<VirtualHost *:${PORT}>
    ErrorLogFormat "[%{u}t] [%-m:%l] [pid %P:tid %T] %7F: %E: [client\ %a]\  %M% ,\ referer\ %{Referer}i"
</VirtualHost>
```

**2. The sidecar container.**

```yaml
waf:
  image: owasp/modsecurity-crs:4.25.3-apache-alpine-202612220412-lts
  environment:
    PARANOIA: "1"
    ANOMALY_INBOUND: "5"
    ANOMALY_OUTBOUND: "4"
    # CRS allows only GET HEAD POST OPTIONS by default (rule 911100). Add what your API uses.
    ALLOWED_METHODS: "GET HEAD POST OPTIONS PUT PATCH DELETE"
    MODSEC_RULE_ENGINE: "On"
    # The image rejects a non-file body over 128 KiB with 413, which the plugin relays as a block.
    # Set both at or above modsecBodyLimit.
    MODSEC_REQ_BODY_NOFILES_LIMIT: "1048576"
    MODSEC_REQ_BODY_LIMIT: "1048576"
    MODSEC_AUDIT_ENGINE: "Off"
    # Networks Traefik reaches the sidecar from. Never 0.0.0.0/0.
    REMOTEIP_INT_PROXY: "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"
  volumes:
    - ./crs-apache/httpd-vhosts.conf:/usr/local/apache2/conf/extra/httpd-vhosts.conf:ro
    - ./crs-rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:/etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:ro
```

### nginx

**1. The inspect-only servers.** Mount [examples/modsecurity/crs-nginx/inspect-only.conf](../examples/modsecurity/crs-nginx/inspect-only.conf) as `/etc/nginx/conf.d/zz-inspect-only.conf`. No other file of the image changes. It adds two servers:

```nginx
# Public: CRS inspects the request here, because the location proxies.
server {
    listen 8080 default_server;
    client_max_body_size 0;
    location / {
        # Also cleared: Range, If-Range, If-None-Match, If-Modified-Since, If-Unmodified-Since.
        proxy_set_header If-Match "";
        proxy_pass http://127.0.0.1:8082;
    }
}

# Internal: answers the requests CRS allowed.
server {
    listen 127.0.0.1:8082;
    modsecurity off;
    location / { return 200 "OK"; }
}
```

Each part has a reason. Keep them if you write your own file:

- **Two servers.** nginx runs the CRS body phase only in front of a proxied `location`. A `return 200` in the public server skips the inspection.
- **`modsecurity off` in the internal server.** The image turns ModSecurity on for every server. Without this line, each allowed request runs through CRS twice.
- **The cleared headers.** Otherwise nginx compares them with its own tiny answer. A `PUT` with `If-Match` then gets 412, which the plugin takes for a block.
- **A loopback port, not a Unix socket.** When nginx is killed (out of memory, or a stop that runs out of time), it leaves the socket file behind. If the same container starts again, nginx finds the file and does not start (`Address in use`). With the default `passthrough`, traffic then goes through without CRS.
- **`PORT: "8081"` on the container.** It moves the image's own server away from 8080. That server answers `/healthz` and `/metrics/nginx` itself, without CRS.
- **`set_real_ip_from` and `real_ip_header X-Real-IP` at `http` level.** The image's `REAL_IP_*` variables apply too late: ModSecurity would log Traefik's address. The file lists the private networks; narrow them to the ones Traefik uses, and never write `0.0.0.0/0`.

**2. The sidecar container.**

```yaml
waf:
  image: owasp/modsecurity-crs:4.25.3-nginx-alpine-202612220412-lts
  environment:
    PORT: "8081"
    # nginx logs the rules that matched at level info. The image default is warn.
    LOGLEVEL: "info"
    PARANOIA: "1"
    ANOMALY_INBOUND: "5"
    ANOMALY_OUTBOUND: "4"
    ALLOWED_METHODS: "GET HEAD POST OPTIONS PUT PATCH DELETE"
    MODSEC_RULE_ENGINE: "On"
    # Set both at or above modsecBodyLimit, as with Apache.
    MODSEC_REQ_BODY_NOFILES_LIMIT: "1048576"
    MODSEC_REQ_BODY_LIMIT: "1048576"
    MODSEC_AUDIT_ENGINE: "Off"
  volumes:
    - ./crs-nginx/inspect-only.conf:/etc/nginx/conf.d/zz-inspect-only.conf:ro
    - ./crs-rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:/etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:ro
```

### Coraza

**1. The inspect-only Caddyfile.** Mount [examples/modsecurity/crs-caddy/Caddyfile](../examples/modsecurity/crs-caddy/Caddyfile) as `/config/caddy/Caddyfile`. It replaces the one the image generates, which proxies to `BACKEND`. The lines that matter:

```caddyfile
{
	order coraza_waf first
	servers {
		# Client IP in the Coraza log: Traefik sends the visitor's address in X-Real-IP.
		trusted_proxies static 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16
		client_ip_headers X-Real-IP
	}
	log {
		output stderr
		format json
		level INFO
	}
}

:8080 {
	coraza_waf {
		# The include lines of the image's own Caddyfile.
	}
	# The answer after CRS allowed the request. No reverse_proxy.
	respond "OK" 200
	# Coraza blocks with an empty body: this gives the visitor a page.
	handle_errors {
		header Content-Type "text/html; charset=utf-8"
		respond "<h1>{err.status_text}</h1>"
	}
}
```

- **`trusted_proxies`** lists the private networks; narrow them to the ones Traefik uses, and never write `0.0.0.0/0`.
- **`format json`** is the format the CrowdSec collection reads.
- The image variables `PORT`, `BACKEND`, `LOGLEVEL`, `ERRORLOG` and `ACCESSLOG` have no effect with a mounted Caddyfile. The CRS and `CORAZA_*` ones do.

**2. The sidecar container.**

```yaml
waf:
  image: ghcr.io/coreruleset/coraza-crs:4.25.3-caddy-alpine-202612230412
  environment:
    BLOCKING_PARANOIA: "1"
    ANOMALY_INBOUND: "5"
    ANOMALY_OUTBOUND: "4"
    ALLOWED_METHODS: "GET HEAD POST OPTIONS PUT PATCH DELETE"
    CORAZA_RULE_ENGINE: "On"
    # Set both at or above modsecBodyLimit, as with Apache. The first is 512 KiB by default.
    CORAZA_REQ_BODY_NOFILES_LIMIT: "1048576"
    CORAZA_REQ_BODY_LIMIT: "1048576"
    # The only response here is the sidecar's own "OK".
    CORAZA_RESP_BODY_ACCESS: "Off"
    CORAZA_AUDIT_ENGINE: "Off"
  volumes:
    - ./crs-caddy/Caddyfile:/config/caddy/Caddyfile:ro
    - ./crs-rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:/opt/coraza/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:ro
```

### All flavours

Do not publish the sidecar's port: only Traefik talks to it.

Traefik fills `X-Real-IP` with the address that connects to it when the header is missing. Behind Cloudflare or another proxy that does not send `X-Real-IP`, that is the proxy's address: the log then names the proxy, and CrowdSec decisions made from it target the proxy instead of the visitor. Set `RemoteIPHeader` (Apache), `real_ip_header` (nginx) or `client_ip_headers` (Coraza) to the header your proxy sends (Cloudflare: `CF-Connecting-IP`), the same one as in [Remediate the visitor, not the proxy](how-to/behind-proxy.md), and accept connections to Traefik only from that proxy: a visitor who connects directly could write any address in that header.

**3. The middleware.** `modsecEnabled` and `modsecUrl` go on the middleware that connects; other routers reuse the connection by name and keep their own failure action.

```yaml
http:
  middlewares:
    # Connects to LAPI, AppSec, and the sidecar, and protects its own router.
    crowdsec:
      plugin:
        bouncer:
          bouncerEnabled: true
          bouncerRemediationHeadersCustomName: X-Crowdsec-Remediation
          lapiEnabled: true
          lapiHost: crowdsec:8080
          lapiInstanceName: shared
          lapiKey: "..."
          lapiMode: stream
          appsecEnabled: true
          appsecHost: crowdsec:7422
          appsecInstanceName: shared
          modsecEnabled: true
          modsecInstanceName: shared
          modsecUrl: http://waf:8080
          modsecBodyLimit: 1048576
          modsecUnhealthyBackOffPeriodSecs: 30
    # Reuses the three connections. A sidecar outage bans here instead of letting the request through.
    crowdsec-admin:
      plugin:
        bouncer:
          bouncerEnabled: true
          bouncerModsecFailureAction: ban
          bouncerModsecBackOffAction: ban
          bouncerRemediationHeadersCustomName: X-Crowdsec-Remediation
          lapiInstanceName: shared
          appsecInstanceName: shared
          modsecInstanceName: shared
```

The ModSec leg works without LAPI or AppSec too: keep `bouncerEnabled: true` and the `modsec*` settings, and leave out every `lapi*` and `appsec*` setting.

**4. Check it.** With the ports of [examples/modsecurity](../examples/modsecurity/README.md):

```bash
curl -i "http://localhost:8000/?file=../../etc/passwd"   # 403, X-Crowdsec-Remediation: a=ban,r=modsec,...
curl -i http://localhost:8000/                          # 200, X-Crowdsec-Remediation: a=pass,...
```

## Tune CRS

Most tuning is environment variables of the image (`PARANOIA`, or `BLOCKING_PARANOIA` with Coraza; `ANOMALY_INBOUND`, `ALLOWED_METHODS`, `MODSEC_REQ_BODY_*` or `CORAZA_REQ_BODY_*`, …). For your own rules and exclusions, mount a file over `/etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` (runs before CRS) or `RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf` (after). The image loads every `*.conf` in that folder. Use ids from 1000000 upwards.

```apache
# Reject a body on DELETE and OPTIONS. CRS already blocks a body on GET and HEAD.
SecRule REQUEST_METHOD "@rx ^(?:DELETE|OPTIONS)$" \
    "id:1000100,phase:1,deny,status:400,log,msg:'Request body not allowed on this method',chain"
    SecRule REQUEST_HEADERS:Content-Length "!@rx ^0?$" "t:none"

# Exception: /api/search takes a GET with a JSON body. Only rule 920170, only on that path.
SecRule REQUEST_URI "@beginsWith /api/search" \
    "id:1000200,phase:1,pass,nolog,ctl:ruleRemoveById=920170"
```

The three flavours load the same file. With Coraza the folder is `/opt/coraza/owasp-crs/rules/`.

**Requests with many fields.** The images reject a request with 1000 arguments or more with a 400, which reaches the visitor as a block (rule 200007). Each value of a JSON body counts as one, so a list of a few hundred objects goes over the limit whatever its size in bytes. Raise `MODSEC_ARGUMENTS_LIMIT` (Apache and nginx) or `CORAZA_ARGUMENTS_LIMIT` (Coraza) if your API takes such bodies; CRS checks every argument, so they also take longer.

**Uploads with `Expect: 100-continue`.** CRS 4.20 and later block any request that carries an `Expect` header (rule 920450), to prevent [Expect-based desync attacks](https://portswigger.net/research/http1-must-die#expect-based-desync-attacks). `curl` and some HTTP clients, such as older .NET ones, send it with larger bodies. Turn it off in the client when you can (`curl -H "Expect:"`). Otherwise, allow it only on the paths that need it: this rule sets the CRS list of restricted headers without `/expect/`. Copy the list from the `crs-setup.conf` of your CRS version.

```apache
# Exception: clients of /upload send Expect: 100-continue.
SecRule REQUEST_URI "@beginsWith /upload" \
    "id:1000300,phase:1,pass,nolog,setvar:'tx.restricted_headers_basic=/content-encoding/ /proxy/ /lock-token/ /content-range/ /if/ /x-http-method-override/ /x-http-method/ /x-method-override/ /x-middleware-subrequest/'"
```

The CRS version matters more than the flavour. Read the CRS release notes, and watch the log, when you change the image tag.

The 400 of the first rule reaches the visitor as a block (`a=ban,r=modsec`), like any 4xx from the sidecar. Raise the paranoia level or lower the anomaly threshold only after watching the log for false positives.

## Read why a request was blocked

The plugin only learns allow or block. The details are in the sidecar's error log (`docker logs waf`): one line per rule that matched, then one `Access denied` line. Each flavour writes them differently.

**Apache, ModSecurity v2:**

```text
[...] [security2:error] [...] [client 203.0.113.7:0]  ModSecurity: Warning. Matched phrase "etc/passwd" at ARGS:file. [file ".../REQUEST-930-APPLICATION-ATTACK-LFI.conf"] [line "123"] [id "930120"] [msg "OS File Access Attempt"] [data "Matched Data: etc/passwd found within ARGS:file: ../../etc/passwd"] [severity "CRITICAL"] [...] [hostname "app.example.com"] [uri "/lfi"] [unique_id "ayqvw9gDByRh2Fc8IvGurAAAAIA"]
[...] [security2:error] [...] [client 203.0.113.7:0]  ModSecurity: Access denied with code 403 (phase 2). Operator GE matched 5 at TX:blocking_inbound_anomaly_score. [...] [id "949110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 40)"] [...] [uri "/lfi"] [unique_id "ayqvw9gDByRh2Fc8IvGurAAAAIA"]
```

**nginx, ModSecurity v3** (with `LOGLEVEL=info`):

```text
2026/12/22 17:13:37 [info] 635#635: *2 ModSecurity: Warning. Matched "Operator `PmFromFile' with parameter `lfi-os-files.data' against variable `ARGS:file' (Value: `../../etc/passwd' ) [file ".../REQUEST-930-APPLICATION-ATTACK-LFI.conf"] [line "104"] [id "930120"] [rev ""] [msg "OS File Access Attempt"] [data "Matched Data: etc/passwd found within ARGS:file: ../../etc/passwd"] [severity "2"] [...] [hostname "app.example.com"] [uri "/lfi"] [unique_id "179795961713.870899"] [ref "..."], client: 203.0.113.7, server: _, request: "GET /lfi?file=../../etc/passwd HTTP/1.1", host: "app.example.com"
2026/12/22 17:13:37 [error] 635#635: *2 [client 203.0.113.7] ModSecurity: Access denied with code 403 (phase 2). Matched "Operator `Ge' with parameter `5' against variable `TX:BLOCKING_INBOUND_ANOMALY_SCORE' (Value: `30' ) [...] [id "949110"] [...] [msg "Inbound Anomaly Score Exceeded (Total Score: 30)"] [...] [uri "/lfi"] [unique_id "179795961713.870899"] [ref ""], client: 203.0.113.7, server: _, request: "GET /lfi?file=../../etc/passwd HTTP/1.1", host: "app.example.com"
```

**Caddy, Coraza** (one JSON object per line):

```text
{"level":"error","ts":1798222723.0344434,"logger":"http.handlers.waf","msg":"[client \"203.0.113.7\"] Coraza: Warning. OS File Access Attempt [file \".../REQUEST-930-APPLICATION-ATTACK-LFI.conf\"] [line \"4780\"] [id \"930120\"] [rev \"\"] [msg \"OS File Access Attempt\"] [data \"Matched Data: etc/passwd found within ARGS:file: ../../etc/passwd\"] [severity \"critical\"] [...] [hostname \"\"] [uri \"/lfi?file=../../etc/passwd\"] [unique_id \"LHcqnyGLRFBXsDNQ\"]"}
{"level":"warn","ts":1798222723.0353394,"logger":"http.handlers.waf","msg":"[client \"203.0.113.7\"] Coraza: Access denied (phase 2). Inbound Anomaly Score Exceeded (Total Score: 30) [...] [id \"949110\"] [...] [severity \"unknown\"] [...] [uri \"/lfi?file=../../etc/passwd\"] [unique_id \"LHcqnyGLRFBXsDNQ\"]"}
```

What a parser or an alert has to know:

| | Apache, v2 | nginx, v3 | Caddy, Coraza |
| --- | --- | --- | --- |
| Level of a matching rule | `security2:error` | `info`: hidden with the image default `LOGLEVEL=warn`, which leaves only the `Access denied` line | By severity: `error` for critical, `warn` for warning, `info` for notice |
| Level of `Access denied` | `security2:error` | `error` | `warn` |
| Visitor's IP | `[client ...]` before `ModSecurity:`, on every line | `client: ...` at the end, on every line. `[client ...]` before `ModSecurity:` only on `Access denied` | `[client "..."]` before `Coraza:`, on every line |
| Severity | A word: `[severity "CRITICAL"]` | A number: `[severity "2"]` is critical, `3` error, `4` warning, `5` notice | A word in lower case: `[severity "critical"]` |
| What matched | `Pattern match ... at ARGS:file` | ``Matched "Operator `Rx' with parameter ... against variable `ARGS:file'`` | The rule message, and `data` |
| `uri` | The path | The path | The path and the query string |
| Extra fields | none | `rev`, `maturity`, `accuracy`, `ref`, and the request line | `rev`, `maturity`, `accuracy`. `hostname` is empty |
| Summary of the scores | Rule 980170, after `Access denied` | Not logged by the image pinned here | Rule 980170, after `Access denied` |

In the three, `id` and `msg` name the rule, and `unique_id` ties the lines of one request together. The address is the visitor's only when the sidecar reads `X-Real-IP` as set above; otherwise it is Traefik's.

The lines quote the part of the request that matched, and Coraza also writes the whole query string: treat these logs as sensitive if your URLs or bodies carry tokens or personal data.

nginx cuts a log line at 2048 bytes. On a request with a very long URL, the end of the line is missing, with the client address in it, and CrowdSec cannot parse that line.

Two uses for these logs:

- **Tuning.** Group by `id` to find false positives, then write an exclusion for that rule and path.
- **Banning.** Let CrowdSec read them with the [crowdsecurity/modsecurity](https://app.crowdsec.net/hub/author/crowdsecurity/collections/modsecurity) collection, which reads the Apache and nginx formats ([Coraza needs another one](#crowdsec-and-the-coraza-log)). For Apache it needs the `ErrorLogFormat` of the example vhost: with the default format of the pinned image, the parser rejects every line and CrowdSec never bans. Its scenario turns a match of one critical rule into a CrowdSec decision, and from then on the plugin bans that IP at the LAPI check, before any WAF runs. With the sidecar in Docker:

  ```yaml
  # acquis.yaml on the CrowdSec engine (the engine needs the Docker socket)
  source: docker
  container_name:
    - waf
  labels:
    type: modsecurity
  ```

  `cscli metrics show acquisition` then shows a `docker:waf` source with its lines parsed.

  - **One match is enough.** A false positive on a critical rule bans the visitor, for 4 hours with CrowdSec's default profile. Tune CRS on your traffic before you connect its log to CrowdSec.
  - **nginx needs `LOGLEVEL=info`.** The `Access denied` line carries `[severity "0"]`, which the scenario ignores. With `warn`, CrowdSec parses the log and never bans.

To check a line by hand: `cscli explain --type modsecurity --log '<the line>'` (`--type caddy` for Coraza). The scenario appears under `Scenarios` when the line counts.

### CrowdSec and the Coraza log

`crowdsecurity/modsecurity` does not read the Coraza format. Install [barnoux/caddy-coraza](https://app.crowdsec.net/hub/author/barnoux/collections/caddy-coraza), a community collection, and label the source `caddy`:

```yaml
# acquis.yaml on the CrowdSec engine
source: docker
container_name:
  - waf
labels:
  type: caddy
```

Its scenario, `barnoux/crs-anomaly-score`, counts the `Access denied` line of rule 949110, so it bans an IP for one request that CRS blocked by score. A critical rule that matches without reaching the threshold does not count, and neither does a request blocked by one of your own `deny` rules. As above, tune CRS before you connect the log: a false positive that blocks also bans.

## When the sidecar is down

A 5xx, a timeout, or an unreachable sidecar is a failure, not a block: the router applies `bouncerModsecFailureAction` (default `passthrough`). After 5 failures in a row, the backoff gate (`modsecUnhealthyBackOffPeriodSecs`, 10 seconds by default, `0` to turn it off) stops calling the sidecar for the cooldown, and the router applies `bouncerModsecBackOffAction` (default `passthrough`).

With the defaults, an outage therefore lets requests through without CRS. Those requests carry `ms=fail` or `ms=backoff` in the [verdict header](how-to/verdict-in-access-logs.md). Alert on ERROR `crowdsec modsec sidecar unavailable` (at most every 5 seconds, with the `reason`) and on WARN `crowdsec modsec backoff started`. INFO `crowdsec modsec backoff ended` marks the recovery.

See [When a WAF is down: failure action and backoff](failure-modes.md#when-a-waf-is-down-failure-action-and-backoff) and the [ModSecurity settings](configuration.md#modsecurity).
