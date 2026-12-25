[Documentation](README.md) › ModSecurity (OWASP CRS)

# ModSecurity (OWASP CRS)

Optional. Next to CrowdSec AppSec, the plugin can send each request to an [OWASP CRS](https://coreruleset.org/) container that runs ModSecurity: the **sidecar**. Use it when you want the full ModSecurity engine and CRS tuning (paranoia level, anomaly threshold, your own `SecRule`s and exclusions) at the edge. Decisions, AppSec, captcha, and CRS then live in one middleware; you do not need a second WAF plugin. The sidecar comes in two flavours, Apache with ModSecurity v2 and nginx with ModSecurity v3; both work, and [their logs differ](#read-why-a-request-was-blocked). A complete, runnable setup of each is in [examples/modsecurity](../examples/modsecurity/README.md) (`make run_modsecurity` and `make run_modsecurity_nginx`).

## How the ModSec leg works

```mermaid
flowchart LR
  Visitor["Visitor"] --> Plugin["Traefik + this plugin"]
  Plugin -->|"1. decision lookup"| LAPI["CrowdSec LAPI"]
  Plugin -->|"2. copy of the request"| AppSec["CrowdSec AppSec"]
  Plugin -->|"3. copy of the request"| Sidecar["CRS sidecar<br/>Apache or nginx + ModSecurity"]
  Plugin -->|"4. original request,<br/>if every check allowed it"| App["Your application"]
  Sidecar -->|"error log: rule id, message, URI, client IP"| Engine["CrowdSec engine<br/>crowdsecurity/modsecurity"]
  Engine -->|"ban for IPs that trip a critical CRS rule"| LAPI
```

The checks run in that order, and the first one that blocks answers: a request AppSec blocks never reaches the sidecar. When the router applies a [rate limit](rate-limit.md), it runs between steps 1 and 2. `bouncerClientTrustedIps` skips all of them. `bypassModsec` in [BouncerActionRules](configuration.md#bounceractionrules) skips only the sidecar; `bypass` skips LAPI, AppSec, and the sidecar, not the rate limit. The full order is in [Order of the checks](how-it-works.md#order-of-the-checks).

The sidecar only inspects. After the CRS request phases (headers and body), it answers HTTP 200 itself; it never proxies to your application. The plugin reads its status:

| Sidecar answer | What the plugin does | Verdict header |
| --- | --- | --- |
| 2xx | Continues to your application. | none |
| 3xx or 4xx | Blocks. The visitor gets the sidecar's response: its status, its page, and its headers except hop-by-hop ones and `Server`. When the sidecar sends no `Cache-Control`, the response carries `Cache-Control: no-cache, no-store`, so a cache in front of Traefik does not store the block. Redirects are not followed. The plugin reads the whole page before it answers, so a visitor who reads slowly does not hold a sidecar connection. A page over 1 MiB, or one the sidecar does not finish, is replaced by the ban page (`bouncerBanFilePath`) with `bouncerRemediationStatusCode`; the plugin logs WARN `crowdsec modsec block page unusable`. | `a=ban,r=modsec` |
| 5xx, timeout, or unreachable | No verdict: applies `bouncerModsecFailureAction`, or `bouncerModsecBackOffAction` while the backoff gate skips the sidecar (see [When a WAF is down](failure-modes.md#when-a-waf-is-down-failure-action-and-backoff)). | `a=ban,r=modsec-failure`, `a=captcha,r=modsec-failure`, `a=ban,r=modsec-backoff`, `a=captcha,r=modsec-backoff`, or none |
| Not called: body over `modsecBodyLimit` | HTTP 413 with `Cache-Control: no-cache, no-store`. | none |
| Not called: a body without `Content-Length` that does not arrive within `modsecBodyReadTimeout` | HTTP 400 with `Cache-Control: no-cache, no-store`, whatever `bouncerModsecFailureAction` says. | `a=error,r=body-read-timeout` |

Request bodies:

- The plugin holds the body in memory, up to `modsecBodyLimit` (8 MiB by default), sends it to the sidecar with its `Content-Length`, and hands the same bytes to your application.
- With AppSec on the same router, the body is read once and shared. `appsecBodyLimit` still cuts what AppSec sees; `modsecBodyLimit` rejects a larger body with 413.
- A body without `Content-Length` (HTTP/1.1 chunked, or HTTP/2 and HTTP/3 without the header) is read and sent to the sidecar like any other, so leaving out `Content-Length` never skips CRS. It must arrive within [`modsecBodyReadTimeout`](configuration.md#modsecbodyreadtimeout) (`30s` by default), or the request gets HTTP 400. A gRPC stream or another body that never ends is always blocked: exclude its route with a `bypassModsec` rule (see [Run streaming request bodies through the WAF legs](how-to/streaming-request-bodies.md)).
- WebSocket handshakes are inspected like any GET. After an allow, the upgraded connection goes straight to your application.

The plugin itself has no list of methods that may carry a body. CRS decides: a body on `GET` or `HEAD` is blocked by rules 920170 and 920171 at paranoia level 1, and you can add your own rule for other methods (see [Tune CRS](#tune-crs)).

## What to expect (speed)

A ballpark, not a promise. Throughput of the CRS sidecar alone (HTTP 200 allow), measured for [traefik-modsecurity](https://github.com/david-garcia-garcia/traefik-modsecurity), the standalone plugin this leg replaces, with the same inspect-only setup:

| Sidecar | GET | POST |
| --- | --- | --- |
| Apache | ~5200 req/s (10 ms) | ~1350 req/s (37 ms) |
| nginx | ~3600 req/s (14 ms) | ~2550 req/s (20 ms) |

The nginx row was measured with a configuration that runs CRS twice on each allowed request; [inspect-only.conf](../examples/modsecurity/crs-nginx/inspect-only.conf) runs it once, so expect better figures than those.

The gap grows with the body. A 40 KB JSON body took about 0.32 s on Apache and 0.025 s on nginx, both with the 4.3.0 image at paranoia level 1 (median of 15 requests, one at a time, on a developer machine).

Every inspected request costs one more HTTP round trip from Traefik to the sidecar. Large bodies cost much more: on the e2e stack, CRS at paranoia level 1 on Apache took about 0.04 s for a 10 KB JSON body and about 3.3 s for a 100 KB one. So:

- Keep `modsecBodyLimit` close to what your application really accepts.
- Keep [`modsecHttpTimeout`](configuration.md#modsechttptimeout) (`10s` by default) above the time CRS needs for your largest body. A timeout is a failure, and with the default `bouncerModsecFailureAction: passthrough` the request then reaches your application without a CRS verdict. Set `ban` where that is not acceptable.
- Skip upload endpoints with `bypassModsec` if CRS adds nothing there.

## Choose the sidecar: Apache or nginx

Both are flavours of the `owasp/modsecurity-crs` image, run the same CRS rules, and give the plugin the same answers.

| | Apache | nginx |
| --- | --- | --- |
| ModSecurity | v2 (2.9), a module of Apache | v3 (libmodsecurity), through a connector |
| Image the example pins | `4.25.3-apache-alpine-202612220412-lts` | `4.25.3-nginx-alpine-202612220412-lts` |
| Speed ([measured](#what-to-expect-speed)) | Ahead on `GET` in the table above | Faster for bodies, by a wide margin on large ones |
| How it answers 200 | A `RewriteRule` in the same server | An internal server on a loopback port |
| Matching rules in the log | Always | Only with `LOGLEVEL=info` |
| Setup file | [crs-apache/httpd-vhosts.conf](../examples/modsecurity/crs-apache/httpd-vhosts.conf) | [crs-nginx/inspect-only.conf](../examples/modsecurity/crs-nginx/inspect-only.conf) |

Take nginx when the application receives JSON or form bodies of more than a few kilobytes. Take Apache when most requests carry no body, or when you already run ModSecurity v2 rules: v3 does not support every v2 directive.

## Set it up

Steps 1 and 2 depend on the flavour. The middleware is the same for both.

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
- **A loopback port, not a Unix socket.** nginx leaves the socket file behind when the container stops, and cannot start again on a restart. With the default `passthrough`, traffic then goes through without CRS.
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

### Both flavours

Do not publish the sidecar's port: only Traefik talks to it.

Traefik fills `X-Real-IP` with the address that connects to it when the header is missing. Behind Cloudflare or another proxy that does not send `X-Real-IP`, that is the proxy's address: the log then names the proxy, and CrowdSec decisions made from it target the proxy instead of the visitor. Set `RemoteIPHeader` (Apache) or `real_ip_header` (nginx) to the header your proxy sends (Cloudflare: `CF-Connecting-IP`), the same one as in [Remediate the visitor, not the proxy](how-to/behind-proxy.md), and accept connections to Traefik only from that proxy: a visitor who connects directly could write any address in that header.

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
curl -i "http://localhost:8000/?file=../../etc/passwd"   # 403, X-Crowdsec-Remediation: a=ban,r=modsec
curl -i http://localhost:8000/                          # 200, no header
```

## Tune CRS

Most tuning is environment variables of the image (`PARANOIA`, `ANOMALY_INBOUND`, `ALLOWED_METHODS`, `MODSEC_REQ_BODY_*`, …). For your own rules and exclusions, mount a file over `/etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` (runs before CRS) or `RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf` (after). The image loads every `*.conf` in that folder. Use ids from 1000000 upwards.

```apache
# Reject a body on DELETE and OPTIONS. CRS already blocks a body on GET and HEAD.
SecRule REQUEST_METHOD "@rx ^(?:DELETE|OPTIONS)$" \
    "id:1000100,phase:1,deny,status:400,log,msg:'Request body not allowed on this method',chain"
    SecRule REQUEST_HEADERS:Content-Length "!@rx ^0?$" "t:none"

# Exception: /api/search takes a GET with a JSON body. Only rule 920170, only on that path.
SecRule REQUEST_URI "@beginsWith /api/search" \
    "id:1000200,phase:1,pass,nolog,ctl:ruleRemoveById=920170"
```

Both flavours load the same file from the same path.

The CRS version matters more than the flavour. CRS 4.25, which both examples pin, blocks a request that carries an `Expect` header (rule 920450), which `curl` and some HTTP clients send with larger bodies; CRS 4.3.0 does not. Read the CRS release notes, and watch the log, when you change the image tag.

The 400 of the first rule reaches the visitor as a block (`a=ban,r=modsec`), like any 4xx from the sidecar. Raise the paranoia level or lower the anomaly threshold only after watching the log for false positives.

## Read why a request was blocked

The plugin only learns allow or block. The details are in the sidecar's error log (`docker logs waf`): one line per rule that matched, then one `Access denied` line. The two flavours write them differently.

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

What a parser or an alert has to know:

| | Apache, v2 | nginx, v3 |
| --- | --- | --- |
| Level of a matching rule | `security2:error` | `info`: hidden with the image default `LOGLEVEL=warn`, which leaves only the `Access denied` line |
| Level of `Access denied` | `security2:error` | `error` |
| Visitor's IP | `[client ...]` before `ModSecurity:`, on every line | `client: ...` at the end, on every line. `[client ...]` before `ModSecurity:` only on `Access denied` |
| Severity | A word: `[severity "CRITICAL"]` | A number: `[severity "2"]` is critical, `3` error, `4` warning, `5` notice |
| What matched | `Pattern match ... at ARGS:file` | ``Matched "Operator `Rx' with parameter ... against variable `ARGS:file'`` |
| Extra fields | none | `rev`, `maturity`, `accuracy`, `ref`, and the request line |
| Summary of the scores | Rule 980170, after `Access denied` | Not logged by the image pinned here |

In both, `id` and `msg` name the rule, `uri` is the path, and `unique_id` ties the lines of one request together. The address is the visitor's only when the sidecar reads `X-Real-IP` as set above; otherwise it is Traefik's.

nginx cuts a log line at 2048 bytes. On a request with a very long URL, the end of the line is missing, with the client address in it, and CrowdSec cannot parse that line.

Two uses for these logs:

- **Tuning.** Group by `id` to find false positives, then write an exclusion for that rule and path.
- **Banning.** Let CrowdSec read them with the [crowdsecurity/modsecurity](https://app.crowdsec.net/hub/author/crowdsecurity/collections/modsecurity) collection, which reads both formats. For Apache it needs the `ErrorLogFormat` of the example vhost: with the default format of the pinned image, the parser rejects every line and CrowdSec never bans. Its scenario turns a match of one critical rule into a CrowdSec decision, and from then on the plugin bans that IP at the LAPI check, before any WAF runs. With the sidecar in Docker:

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

To check a line by hand: `cscli explain --type modsecurity --log '<the line>'`. The scenario appears under `Scenarios` when the line counts.

## When the sidecar is down

A 5xx, a timeout, or an unreachable sidecar is a failure, not a block: the router applies `bouncerModsecFailureAction` (default `passthrough`). After 5 failures in a row, the backoff gate (`modsecUnhealthyBackOffPeriodSecs`, 10 seconds by default, `0` to turn it off) stops calling the sidecar for the cooldown, and the router applies `bouncerModsecBackOffAction` (default `passthrough`).

With the defaults, an outage therefore lets requests through without CRS and without a verdict header; the Traefik log is where you notice it. Alert on ERROR `crowdsec modsec sidecar unavailable` (at most every 5 seconds, with the `reason`) and on WARN `crowdsec modsec backoff started`. INFO `crowdsec modsec backoff ended` marks the recovery.

See [When a WAF is down: failure action and backoff](failure-modes.md#when-a-waf-is-down-failure-action-and-backoff) and the [ModSecurity settings](configuration.md#modsecurity).
