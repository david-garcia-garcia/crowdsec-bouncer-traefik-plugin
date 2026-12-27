[Documentation](../README.md) › [How-to](README.md) › Run streaming request bodies through the WAF legs

# Run streaming request bodies through the WAF legs

AppSec and ModSec read the request body before they judge a request. A body without `Content-Length` (HTTP/1.1 chunked, or HTTP/2 and HTTP/3 without the header) is read like any other, under a total deadline per WAF: [`appsecBodyReadTimeout`](../configuration.md#appsecbodyreadtimeout) and [`modsecBodyReadTimeout`](../configuration.md#modsecbodyreadtimeout), `30s` by default. The body must end, or reach that WAF's body limit, within the timeout. Otherwise the request is blocked with HTTP 400 and the verdict header `a=error,r=body-read-timeout`, whatever the failure action says, and Traefik logs a WARN line that names the request (at most one line every 5 seconds per WAF).

Leaving out `Content-Length` therefore does not skip inspection, on either WAF. A request body that never ends is blocked when the timeout fires, unless it reaches the body limit first: then AppSec inspects the first `appsecBodyLimit` bytes and lets the rest through, and ModSec answers HTTP 413. ModSec reads the body of any method; AppSec reads it only for POST, PUT, PATCH, and DELETE.

## What passes, what is blocked

| Request | Result |
| ------- | ------ |
| gRPC or Connect unary call | Passes. The body ends after one message and is inspected. |
| An upload without `Content-Length` that ends within the timeout | Passes after inspection. The WAF sees at most its body limit; with AppSec, the rest reaches your application uninspected; with ModSec, a body over `modsecBodyLimit` gets HTTP 413. |
| An empty POST without `Content-Length` (for example `restic init` against `rest-server`) | Passes after inspection. |
| gRPC client streaming or bidirectional streaming | Blocked after the timeout: the request body stays open for the life of the call. |
| Connect client or bidirectional streaming | Blocked after the timeout, for the same reason. |
| A long upload without `Content-Length` that does not finish within the timeout | Blocked. With the defaults a client must send 10 MB to AppSec in 30 s, about 2.8 Mbit/s. |
| WebSockets | Not affected: the handshake is a GET without a body. |
| Response streaming (server-sent events, gRPC server streaming, downloads) | Not affected: only the request body is read. |
| A body with a `Content-Length` | Not affected by these timeouts. Traefik's entry point `readTimeout` (60 seconds by default) still applies: an upload it cuts gets `a=error,r=server-read-timeout`. |

## Exclude a streaming route

Skip the WAF on the routes that stream request bodies with [`bouncerActionRules`](../configuration.md#bounceractionrules). `bypassAppsec` skips AppSec, `bypassModsec` skips ModSec, and `bypass` skips LAPI, AppSec, and ModSec. Use the action for the WAFs that run on that router.

A gRPC service, matched by its path (`/<package>.<Service>/<Method>`):

```yaml
bouncerActionRules:
  - name: grpc-signal-stream
    path: "^/signalexchange\\.SignalExchange/"
    action: [bypassAppsec, bypassModsec]
```

A host that only serves streaming RPCs:

```yaml
bouncerActionRules:
  - name: grpc-host
    host: "^grpc\\.example\\.com$"
    action: [bypassAppsec, bypassModsec]
```

gRPC by `Content-Type`, always together with a host or a path:

```yaml
bouncerActionRules:
  - name: grpc-on-api-host
    host: "^api\\.example\\.com$"
    headers:
      Content-Type: "^application/grpc"
    action: [bypassAppsec, bypassModsec]
```

A long-upload endpoint, limited to its method:

```yaml
bouncerActionRules:
  - name: large-uploads
    method: "^(POST|PUT)$"
    path: "^/upload/"
    action: [bypassModsec]
```

If AppSec runs on that router too, it still inspects the upload up to `appsecBodyLimit`, so that part must arrive within `appsecBodyReadTimeout`. Add `bypassAppsec` when it cannot.

A route that must skip every CrowdSec check, LAPI decisions included:

```yaml
bouncerActionRules:
  - name: internal-stream
    host: "^stream\\.internal\\.example\\.com$"
    action: [bypass]
```

A `bypass`, `bypassAppsec`, or `bypassModsec` rule with a `path` skips nothing when the path can be read more than one way, and never skips AppSec under `/crowdsec-internal/challenge/` (see [`bouncerActionRules`](../configuration.md#bounceractionrules)).

When the router has a captcha and its rate limit can answer with one (a bucket with `action: captcha`, or `rateLimitFailureAction` or `rateLimitBackOffAction` set to `captcha`), the plugin also reads up to 64 KiB of a POST before the WAFs, without a timeout of its own. A stream that sends less than that waits until it ends or the entry point `readTimeout` cuts it. Add `bypassRateLimit` to the rule of that route, or `bypassCaptcha` to keep the limit without the captcha.

## What you give up

- A matching request is not inspected at all by the WAF the rule skips: not its headers, not the first bytes of its body.
- LAPI decisions still apply with `bypassAppsec` and `bypassModsec`: a banned IP is still banned. Only `bypass` skips them too.
- `Content-Type`, like every header, comes from the client. A rule that matches on `Content-Type` alone lets any client skip the WAF by sending that header. Always scope it with `host`, `path`, or both.

## Slow but finite uploads

When the body does end, but more slowly than the timeout allows, raise the timeout of that WAF instead of skipping it:

```yaml
appsecBodyReadTimeout: 2m
modsecBodyReadTimeout: 2m
```

Traefik's entry point has its own limit for reading a request, `readTimeout`, 60 seconds by default. Raise it above the timeout of the WAF, in the static configuration, or it cuts the upload first (`a=error,r=server-read-timeout`):

```yaml
entryPoints:
  websecure:
    transport:
      respondingTimeouts:
        readTimeout: 150s
```

The timeout is the total time to receive the body up to the WAF's limit, not the time between two bytes. When ModSec runs next to AppSec and [`modsecBodyLimit`](../configuration.md#modsecbodylimit) is larger than [`appsecBodyLimit`](../configuration.md#appsecbodylimit), ModSec reads the rest under its own timeout, so the longest wait is the sum of both.

## How fast the block arrives

The plugin cuts the read when the timeout fires and answers at once, without waiting for the client to end its body. Measured with Traefik v3.8.3 in this repository's end-to-end tests: with a 2 s timeout, a stalled HTTP/1.1 chunked body and a stalled HTTP/2 body are both answered HTTP 400 after 2.0 s, while the client only ends its body after 5 s. HTTP/3 is expected to behave the same way, but is not measured.

Use Traefik v3.7.17 or later for the HTTP/1.1 cut. With the same 2 s `appsecBodyReadTimeout` test, Traefik v3.7.17, v3.7.19 and v3.8.3 answer the stalled HTTP/1.1 body after 2.0 s. Traefik v3.7.11 and v3.7.16 also answer HTTP 400 with `a=error,r=body-read-timeout`, but only after 5.0 s, when the client ends its body. ModSec reads the body with the same code under `modsecBodyReadTimeout`.
