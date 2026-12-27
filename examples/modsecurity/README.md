# Example: ModSecurity or Coraza with CRS next to CrowdSec

One Traefik middleware checks every request against CrowdSec decisions (LAPI), CrowdSec AppSec, and an OWASP CRS sidecar running ModSecurity or Coraza. CrowdSec also reads the sidecar's log, so an IP that attacks gets a CrowdSec ban.

The sidecar runs on Apache (ModSecurity v2), on nginx (ModSecurity v3) or on Caddy (Coraza). Everything on this page works with the three. [Which one to choose](../../docs/modsecurity.md#choose-the-sidecar-apache-nginx-or-coraza).

| File | What it is |
| --- | --- |
| [docker-compose.yml](docker-compose.yml) | Traefik with the plugin, `whoami` as the application, the CRS sidecar `waf` (Apache), and CrowdSec. |
| [docker-compose.nginx.yml](docker-compose.nginx.yml) | Swaps `waf` for the nginx sidecar. |
| [docker-compose.coraza.yml](docker-compose.coraza.yml) | Swaps `waf` for the Coraza sidecar, and makes CrowdSec read its log. |
| [dynamic.yml](dynamic.yml) | The middlewares. `crowdsec` connects to LAPI, AppSec, and the sidecar and protects `/`. `crowdsec-admin` reuses the three connections for `/admin` and bans when the sidecar is down. |
| [crs-apache/httpd-vhosts.conf](crs-apache/httpd-vhosts.conf) | Makes the sidecar inspect-only: after CRS, Apache answers 200 itself instead of proxying anywhere. |
| [crs-nginx/inspect-only.conf](crs-nginx/inspect-only.conf) | The same for nginx, with an internal server that answers 200. |
| [crs-caddy/Caddyfile](crs-caddy/Caddyfile) | The same for Coraza: Caddy answers 200 itself. |
| [crs-rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf](crs-rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf) | Two local rules: reject a body on `DELETE` and `OPTIONS`, and let `/api/search` take a `GET` with a body. |
| [acquis.yaml](acquis.yaml) | CrowdSec reads the Traefik access log, serves AppSec on port 7422, and reads the sidecar log (`type: modsecurity`). |
| [acquis.coraza.yaml](acquis.coraza.yaml) | The same for the Coraza sidecar log (`type: caddy`). |

## Run it

You need Docker with Compose, `make`, and free port 8000. From the repository root:

```bash
make run_modsecurity         # Apache sidecar
make run_modsecurity_nginx   # nginx sidecar, needs Docker Compose 2.24.4 or later
make run_modsecurity_coraza  # Coraza sidecar, needs Docker Compose 2.24.4 or later
```

Run one of them: they use the same containers, and each command replaces the sidecar of the previous one.

Give CrowdSec about 20 seconds to install its collections on the first start. Until the plugin has downloaded the decisions, every request gets a 403 with `X-Crowdsec-Remediation: a=ban,r=stream-unhealthy`. A failed download is tried again after 60 seconds, so this can last about a minute.

## Try it

`X-Crowdsec-Remediation` tells which check answered. Every result below was checked against this stack.

```bash
# Clean request: 200, no remediation header.
curl -i http://localhost:8000/

# Path traversal in the query string: CRS blocks it. 403, X-Crowdsec-Remediation: a=ban,r=modsec
curl -i "http://localhost:8000/?file=../../etc/passwd"

# XSS in a form body: the body reaches CRS. 403, a=ban,r=modsec
curl -i -X POST --data-urlencode 'q=<script>alert(1)</script>' http://localhost:8000/form

# GET with a body: CRS rule 920170 blocks it. 403, a=ban,r=modsec
curl -i -X GET -H 'Content-Type: application/json' --data '{"q":1}' http://localhost:8000/x

# The same on /api/search: the local exception (rule 1000200) lets it through. 200
curl -i -X GET -H 'Content-Type: application/json' --data '{"q":1}' http://localhost:8000/api/search

# DELETE is allowed because ALLOWED_METHODS lists it. 200
curl -i -X DELETE http://localhost:8000/items/1

# DELETE with a body: the local rule 1000100 answers 400. 400, a=ban,r=modsec
curl -i -X DELETE -H 'Content-Type: application/json' --data '{"a":1}' http://localhost:8000/items/1

# CrowdSec AppSec virtual patching runs before the sidecar. 403, a=ban,r=appsec
curl -i http://localhost:8000/.env
```

## See what happens when the sidecar is down

```bash
docker stop waf

# The default is passthrough: 200
curl -i http://localhost:8000/

# /admin sets bouncerModsecFailureAction: ban. 403, a=ban,r=modsec-failure
curl -i http://localhost:8000/admin

docker start waf
```

After 5 failures in a row the plugin stops calling the sidecar for 30 seconds, and `/admin` answers `a=ban,r=modsec-backoff`. See [Failure modes](../../docs/failure-modes.md).

## See why a request was blocked

The plugin only learns "allow" or "block". The details are in the sidecar's error log, one line per rule:

```bash
docker logs waf 2>&1 | grep -E "ModSecurity: |Coraza: "
```

```text
[...] [security2:error] [...] [client 172.18.0.1:0]  ModSecurity: Access denied with code 403 (phase 2). Operator GE matched 5 at TX:blocking_inbound_anomaly_score. [file "/etc/modsecurity.d/owasp-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf"] [line "233"] [id "949110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 5)"] [...] [uri "/x"] [unique_id "..."]
```

The nginx sidecar writes the same facts in another format:

```text
2026/12/22 17:13:37 [error] 635#635: *2 [client 172.18.0.1] ModSecurity: Access denied with code 403 (phase 2). Matched "Operator `Ge' with parameter `5' against variable `TX:BLOCKING_INBOUND_ANOMALY_SCORE' (Value: `5' ) [file "/etc/modsecurity.d/owasp-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf"] [line "222"] [id "949110"] [...] [uri "/x"] [unique_id "..."] [ref ""], client: 172.18.0.1, server: _, request: "GET /x HTTP/1.1", host: "localhost:8000"
```

The Coraza sidecar writes JSON lines, and its `uri` includes the query string:

```text
{"level":"warn","ts":1798222723.0353394,"logger":"http.handlers.waf","msg":"[client \"172.18.0.1\"] Coraza: Access denied (phase 2). Inbound Anomaly Score Exceeded (Total Score: 5) [file \"/opt/coraza/owasp-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf\"] [line \"12969\"] [id \"949110\"] [...] [uri \"/x\"] [unique_id \"...\"]"}
```

In the three, read `id` and `msg` on the lines just before the `Access denied` line: they name the rules that added to the score. The client is the visitor's IP as Traefik sent it in `X-Real-IP`. [All the differences](../../docs/modsecurity.md#read-why-a-request-was-blocked).

CrowdSec reads the same lines:

```bash
docker exec crowdsec cscli metrics show acquisition
```

The `docker:waf` row counts lines read and parsed by `crowdsecurity/modsecurity`, or by `barnoux/caddy-coraza` with the Coraza sidecar. In this local demo every client is a private address, so the lines are whitelisted and no ban follows. Behind a real public IP, the `crowdsecurity/modsecurity` scenario turns one match of a critical rule into a CrowdSec decision, and the plugin then bans that IP before any WAF runs. With Coraza, the `barnoux/crs-anomaly-score` scenario does it for one blocked request.

## Stop it

```bash
docker compose -f examples/modsecurity/docker-compose.yml down -v
```
