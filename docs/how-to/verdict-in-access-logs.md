[Documentation](../README.md) › [How-to](README.md) › See the verdict in access logs

# See the verdict in access logs

Set `bouncerRemediationHeadersCustomName` to a header name, and the plugin adds that header to every response it blocks or challenges. Add the same name to Traefik's `accessLog.fields.headers` to see it in your logs.

```yaml
bouncerRemediationHeadersCustomName: cs-remediation
```

```yaml
# Traefik static configuration
accessLog:
  format: json # the default format does not print kept headers
  fields:
    headers:
      names:
        cs-remediation: keep
```

Set the first one on the middleware of every router whose verdicts you want to see; it is not shared between middlewares. In the JSON log, the value is in the field `downstream_Cs-Remediation`. The visitor receives the header too. To check it, trigger a ban as in [Test a ban or a captcha](test-ban-or-captcha.md).

The value is a list of `key=value` pairs separated by commas with no spaces, in the [Structured Fields](https://www.rfc-editor.org/rfc/rfc9651.html) dictionary syntax, so any Structured Fields parser reads it:

| Key | Meaning | Present |
| --- | ------- | ------- |
| `a` | What was done: `ban`, `captcha`, `error`, or another action returned by AppSec. | Always |
| `r` | Why: one of the reasons in the table below. | Always |
| `o` | The CrowdSec decision origin: `crowdsec`, `cscli`, `CAPI`, or `lists:<name>` for a blocklist. | With `r=lapi`, when the decision has an origin |
| `b` | The rate-limit bucket name. | With `r=ratelimit`, when a bucket answered |

A value that is not a plain word (for example a bucket name that starts with a digit) is written in double quotes: `b="10rps"`. Keys may be added later, so read them by name, not by position.

```text
a=ban,r=lapi,o=CAPI
a=ban,r=lapi,o=lists:firehol_level1
a=captcha,r=ratelimit,b=per-ip-soft
a=ban,r=appsec-failure
```


| Value | Meaning |
| ----- | ------- |
| `a=ban,r=rules` | Banned by a `bouncerActionRules` rule. |
| `a=ban,r=lapi` / `a=ban,r=lapi,o=<origin>` | Banned by a CrowdSec decision. `o` is the decision origin. |
| `a=ban,r=lapi-failure` | LAPI was unreachable, and the failure action is `ban`. |
| `a=ban,r=lapi-backoff` | LAPI kept failing, so the backoff gate did not call it (`live` and `none`), and the backoff action is `ban`. |
| `a=ban,r=stream-unhealthy` | Decisions could not be refreshed for too long, and the failure action is `ban`. |
| `a=ban,r=cache-fail` | The LAPI Redis cache could not be read (see [The LAPI Redis cache](../failure-modes.md#the-lapi-redis-cache)), and `bouncerLapiRedisFailureAction` is `ban`. |
| `a=ban,r=appsec` | Blocked by AppSec. |
| `a=ban,r=appsec-challenge-empty` | AppSec asked for a bot challenge but sent no page, so a ban was served instead. |
| `a=ban,r=appsec-action-empty` | AppSec returned an action this plugin cannot show (for example a custom `SetRemediation("tarpit")`) and sent no page, so a ban was served instead. |
| `a=ban,r=appsec-failure` | AppSec was unreachable, and the failure action is `ban`; or AppSec answered 403 without an action the plugin can read, whatever the failure action. |
| `a=ban,r=appsec-backoff` | AppSec kept failing, so the backoff gate did not call it, and the backoff action is `ban`. |
| `a=ban,r=modsec` | Blocked by the ModSecurity CRS sidecar. The visitor got the sidecar's response. |
| `a=ban,r=modsec-failure` | The ModSecurity sidecar gave no verdict, and the failure action is `ban`. |
| `a=ban,r=modsec-backoff` | The ModSecurity sidecar kept failing, so the backoff gate did not call it, and the backoff action is `ban`. |
| `a=ban,r=ratelimit,b=<bucket>` | A rate-limit bucket with `action: ratelimit` is over its limit, or a bucket with `action: captcha` is and this router has no captcha or a `bypassCaptcha` rule matched. `b` is the bucket name. |
| `a=ban,r=ratelimit-failure` | The rate-limit Redis could not answer (see [When Redis is down](../rate-limit.md)), and `rateLimitFailureAction` is `ban`. |
| `a=ban,r=ratelimit-backoff` | The rate-limit backoff gate skipped Redis after repeated failures, and `rateLimitBackOffAction` is `ban`. |
| `a=ban,r=captcha-downgrade` | A captcha was due, but this router has no captcha configured, or its captcha page could not be loaded, so a ban was served. |
| `a=captcha,r=rules` | Captcha from a `bouncerActionRules` rule. |
| `a=captcha,r=lapi` / `a=captcha,r=lapi,o=<origin>` | Captcha from a CrowdSec decision. |
| `a=captcha,r=lapi-failure` | LAPI was unreachable, and the failure action is `captcha`. |
| `a=captcha,r=lapi-backoff` | The LAPI backoff gate did not call LAPI, and the backoff action is `captcha`. |
| `a=captcha,r=stream-unhealthy` | Decisions could not be refreshed for too long, and the failure action is `captcha`. |
| `a=captcha,r=cache-fail` | The LAPI Redis cache could not be read, and `bouncerLapiRedisFailureAction` is `captcha`. |
| `a=captcha,r=appsec-failure` | AppSec was unreachable, and the failure action is `captcha`. |
| `a=captcha,r=appsec-backoff` | The AppSec backoff gate did not call AppSec, and the backoff action is `captcha`. |
| `a=captcha,r=modsec-failure` | The ModSecurity sidecar gave no verdict, and the failure action is `captcha`. |
| `a=captcha,r=modsec-backoff` | The ModSec backoff gate did not call the sidecar, and the backoff action is `captcha`. |
| `a=captcha,r=ratelimit,b=<bucket>` | A rate-limit bucket with `action: captcha` is over its limit, and this router served its captcha page. `b` is the bucket name. |
| `a=captcha,r=ratelimit` | The rate limit checked a captcha form posted on this router, the answer was wrong, and the captcha page was served again. |
| `a=captcha,r=ratelimit-failure` | The rate-limit Redis could not answer (see [When Redis is down](../rate-limit.md)), and `rateLimitFailureAction` is `captcha`. |
| `a=captcha,r=ratelimit-backoff` | The rate-limit backoff gate skipped Redis after repeated failures, and `rateLimitBackOffAction` is `captcha`. |
| `a=captcha,r=appsec` | AppSec asked for a captcha, and this router served its own captcha page. |
| `a=captcha,r=challenge` | AppSec served a bot-detection challenge. |
| `a=captcha,r=solved` | The visitor just solved the captcha and is being redirected back. |
| `a=error,r=client-disconnected` | The client disconnected while the plugin read the request body for AppSec or ModSec, or before the WAF or the rate-limit Redis answered, waiting for a connection included. Answered HTTP 499 `Client Closed Request`. Not a ban. |
| `a=error,r=server-read-timeout` | The entry point [`readTimeout`](https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/) cut the upload while AppSec or ModSec was reading the request body. Answered HTTP 499 `Client Closed Request` on HTTP/1.1 and HTTP 400 `Bad Request` on HTTP/2. Not a ban. |
| `a=error,r=client-body-read` | The request body could not be read whole for AppSec or ModSec while the client was still connected (for example malformed chunked encoding). Answered HTTP 400 `Bad Request`. Not a ban. |
| `a=error,r=body-read-timeout` | A request body without `Content-Length` did not arrive within `appsecBodyReadTimeout` or `modsecBodyReadTimeout`. Answered HTTP 400 `Bad Request` whatever the failure action. Not a ban. A gRPC stream or another body that never ends gets this: see [Run streaming request bodies through the WAF legs](streaming-request-bodies.md). |
| `a=<action>,r=appsec` | Any other action returned by AppSec. |

A `ban` or `challenge` value with HTTP status 499 means the verdict stands but the client left before it received the whole page. When the client left in the middle of the page, the client saw the original status and only the access log shows 499. A `compress` middleware listed before the bouncer hides that change, and the access log keeps the original status. A page cut by the entry point `writeTimeout` also keeps it, and the plugin logs a WARN.

Requests that are let through get no header. A client address that cannot be read (`RemoteAddr` is not `host:port`, or the chosen text is not an IP) is HTTP 502 `Bad Gateway`, also with no header. So are HTTP 413 for a body over [`modsecBodyLimit`](../configuration.md#modsecbodylimit), and HTTP 404 under `/crowdsec-internal/challenge/` when AppSec does not answer the request itself.
