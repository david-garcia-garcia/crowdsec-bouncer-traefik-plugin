[Documentation](../README.md) › [How-to](README.md) › Put a request id on the ban page

# Put a request id on the ban page

`bouncerTraceHeadersCustomName` copies one request header into the ban page as `{{ .TraceID }}`, so visitors can quote it to support.

```yaml
bouncerTraceHeadersCustomName: X-Request-ID
bouncerBanFilePath: /ban.html
```

Set both on the middleware of each router that serves the page; they are not shared between middlewares. `bouncerBanFilePath` is a path inside the Traefik container, so mount the file there. The plugin's own [ban.html](../../ban.html) already shows the id when there is one.

Only values made of letters, digits, `_`, `.`, `:`, and `-` (up to 200 characters) are inserted; anything else is left out, so the header cannot inject markup. When the header has several values, the first one is used.

The ban template can also use:

- `{{ .ClientIP }}` — the visitor's IP
- `{{ .Domain }}` — the requested host
- `{{ .RemediationReason }}` — `LAPI`, `APPSEC`, `MODSEC`, `RATE_LIMIT`, or `TECHNICAL_ISSUE`. `LAPI` also covers a `ban` action rule. `TECHNICAL_ISSUE` is a decision list that could not be refreshed or a LAPI Redis cache that could not be read. `MODSEC` is a ban because the sidecar gave no verdict: a request that ModSecurity itself blocks shows the sidecar's page, not this one.

The [`ban.html`](../../ban.html) at the root of the repository is a page to start from. [examples/custom-ban-page](../../examples/custom-ban-page/README.md) shows how to mount one; its page is static and prints none of these fields. Without `bouncerBanFilePath`, a ban is just the status code with an empty body. The same happens when the file cannot be read or does not parse: the plugin logs `crowdsec bouncer ban template unavailable` at ERROR at startup and serves the status code alone.

## Find the same request in access logs and in CrowdSec AppSec

On a router that runs AppSec, the same value is sent to AppSec as `X-Crowdsec-Appsec-Transaction-Id`. CrowdSec uses it as the request's `request_uuid`: the `request_uuid` field of its AppSec log lines (most of them at debug level) and `evt.Parsed.req_uuid` in its AppSec events. One id then links:

- the ban page the visitor sees (`{{ .TraceID }}`),
- the Traefik access log line, when the header is listed in `accessLog.fields.headers`,
- the CrowdSec AppSec log lines and events of that request.

```yaml
# Traefik static configuration
accessLog:
  format: json # the default format does not print kept headers
  fields:
    headers:
      names:
        X-Request-ID: keep
```

When the header is missing, or its value is not a valid id, nothing is sent and CrowdSec generates its own `request_uuid`. The ban page then shows no id.

A router that runs AppSec removes every client header whose name starts with `X-Crowdsec-Appsec-` from each request, so a client cannot send its own `X-Crowdsec-Appsec-Transaction-Id`. For the same reason, `bouncerTraceHeadersCustomName` cannot be a name in that namespace on such a router: startup fails.

### Set the header at a trusted proxy or CDN

The plugin cannot tell who wrote the header. Set it at your CDN or front proxy, and have that proxy replace any value the client sent. Otherwise:

1. A client that can send the header chooses the `request_uuid` CrowdSec records for its requests.
2. Two requests sent with the same id share one `request_uuid`, so that id cannot tell their log lines and events apart.
3. A client can reuse the id of another visitor's request and mix its own requests into that visitor's trail.
4. When CRS sampling is below 100 % (`tx.sampling_percentage`), CRS decides whether to inspect a request from a hash of this id, so whoever chooses the id also chooses whether CRS inspects the request. The CRS default, 100 %, inspects every request.
