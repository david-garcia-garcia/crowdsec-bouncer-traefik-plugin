[Documentation](../README.md) › [How-to](README.md) › See the verdict in access logs

# See the verdict in access logs

Set `bouncerRemediationHeadersCustomName` to a header name, and every response of the router carries that header, with the verdict of the plugin and the state of each check. Add the same name to Traefik's `accessLog.fields.headers` to see it in your logs.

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

The value is a list of `key=value` pairs separated by commas with no spaces, in the [Structured Fields](https://www.rfc-editor.org/rfc/rfc9651.html) dictionary syntax, so any Structured Fields parser reads it. See [Reference: keys and values](#reference-keys-and-values) for every key.

A value that is not a plain word (for example a bucket name that starts with a digit) is written in double quotes: `b="10rps"`. Keys may be added later, so read them by name, not by position.

```text
a=pass,l=ok,rl=ok,as=ok,ms=ok
a=ban,r=lapi,o=CAPI,l=block
a=captcha,r=ratelimit,b=per-ip-soft,l=ok,rl=block
a=ban,r=appsec-failure,l=ok,rl=ok,as=fail,as-r=down
```

The value starts with what was done (`a`) and why (`r`). The names of the matching action rules and the [state of every check](#the-state-of-every-check) follow. `m=observe` at the end means that the plugin [did not act on the verdict](#verdicts-that-were-only-observed). The table leaves out everything after `a`, `r`, `o` and `b`.

| Value | Meaning |
| ----- | ------- |
| `a=pass` | No check answered, and the request went on to your application. |
| `a=pass,r=trusted` | The client is in [`bouncerClientTrustedIps`](trusted-ips.md): no check and no action rule ran. |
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
| `a=ban,r=captcha-failure` | A captcha was due, the captcha Redis (`captchaGateMode: ip`) could not say whether the visitor solved it, and `captchaRedisFailureAction` is `ban`. |
| `a=ban,r=captcha-backoff` | The same, while the backoff gate skipped that Redis and `captchaRedisBackOffAction` is `ban`. |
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
| `a=captcha,r=unchecked` | A captcha form reached a router that [only observes](observe-before-enforcing.md) what would have checked it. Answered HTTP 302 to the same page, without asking the captcha provider and without a cookie. |
| `a=error,r=client-disconnected` | The client disconnected while the plugin read the request body for AppSec or ModSec, or before the WAF or the rate-limit Redis answered, waiting for a connection included. Answered HTTP 499 `Client Closed Request`. Not a ban. |
| `a=error,r=server-read-timeout` | The entry point [`readTimeout`](https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/) cut the upload while AppSec or ModSec was reading the request body. Answered HTTP 499 `Client Closed Request` on HTTP/1.1 and HTTP 400 `Bad Request` on HTTP/2. Not a ban. |
| `a=error,r=client-body-read` | The request body could not be read whole for AppSec or ModSec while the client was still connected (for example malformed chunked encoding). Answered HTTP 400 `Bad Request`. Not a ban. |
| `a=error,r=body-read-timeout` | A request body without `Content-Length` did not arrive within `appsecBodyReadTimeout` or `modsecBodyReadTimeout`. Answered HTTP 400 `Bad Request` whatever the failure action. Not a ban. A gRPC stream or another body that never ends gets this: see [Run streaming request bodies through the WAF legs](streaming-request-bodies.md). |
| `a=error,r=body-too-large` | The body is over [`modsecBodyLimit`](../configuration.md#modsecbodylimit). Answered HTTP 413. |
| `a=error,r=challenge-unanswered` | AppSec did not answer a request under `/crowdsec-internal/challenge/`. Answered HTTP 404. |
| `a=error,r=client-address` | The client address could not be read: `RemoteAddr` is not `host:port`, or the chosen text is not an IP. Answered HTTP 502. |
| `a=error,r=unfinished` | The plugin stopped before it had an answer, which is a defect in the plugin. The Traefik log has the panic. |
| `a=<action>,r=appsec` | Any other action returned by AppSec. |
| `a=unknown,r=appsec` | AppSec returned a page with an action that has no character the header can hold. |

A `ban` or `challenge` value with HTTP status 499 means the verdict stands but the client left before it received the whole page. When the client left in the middle of the page, the client saw the original status and only the access log shows 499. A `compress` middleware listed before the bouncer hides that change, and the access log keeps the original status. A page cut by the entry point `writeTimeout` also keeps it, and the plugin logs a WARN.

## The state of every check

After the verdict, the value has one key per check, in the order they run: `l` (LAPI), `rl` (rate limit), `as` (AppSec), `ms` (ModSec). They show a request that passed because a check was down, and which other checks were down when one blocked.

The state is `ok`, `block`, `fail`, `backoff`, `bypass`, or `off` (the router does not use the check). After a `fail`, the key with `-r` tells its cause: `as=fail,as-r=http-401`. [Reference: keys and values](#reference-keys-and-values) explains each one.

When a [`bouncerActionRules`](../configuration.md#bounceractionrules) rule matches, `rules` comes before those keys with its name, whatever the rule does, a bypass included. Several matching rules are joined by `:` in the order of the configuration: `rules=no-appsec:health`. When a `ban` rule matches, `rules` has only that rule, because the others no longer apply. Characters outside printable ASCII are left out of the name, and a name with no other character gives `rules=unknown`.

A client in `bouncerClientTrustedIps` skips the plugin as a whole, action rules included, so its value has no check and no `rules`: `a=pass,r=trusted`.

A key is missing when an earlier check answered first, and when the visitor disconnected, or the request body could not be read, before the check had a verdict (`a=error`).

The state is what happened to the check, not what the plugin did about it. A failure answered with a ban is `fail`. Read `a` and `m` to know whether the request was stopped.

| Situation | Header |
| --------- | ------ |
| Every check allows the request | `a=pass,l=ok,rl=ok,as=ok,ms=ok` |
| AppSec is backing off and ModSec is down, both with `passthrough` | `a=pass,l=ok,rl=ok,as=backoff,ms=fail,ms-r=down` |
| AppSec is down with `passthrough`, and ModSec blocks | `a=ban,r=modsec,l=ok,rl=ok,as=fail,as-r=down,ms=block` |
| ModSec is down, and its failure action is `ban` | `a=ban,r=modsec-failure,l=ok,rl=ok,as=ok,ms=fail,ms-r=down` |
| The router uses only LAPI, and LAPI allows the request | `a=pass,l=ok,rl=off,as=off,ms=off` |
| The `bypassAppsec` rule `no-appsec` matches | `a=pass,rules=no-appsec,l=ok,rl=ok,as=bypass,ms=ok` |
| The client is in `bouncerClientTrustedIps` | `a=pass,r=trusted` |
| The `ban` rule `deny-admin` matches | `a=ban,r=rules,rules=deny-admin` |
| The rate-limit bucket `login` is over its limit | `a=ban,r=ratelimit,b=login,l=ok,rl=block` |
| CrowdSec bans the address | `a=ban,r=lapi,o=CAPI,l=block` |

To find the requests that passed while a check was down, look for `a=pass` together with `=fail` or `=backoff`.

Some states need a second look:

- `l-r=http-403` is a LAPI that is up and rejects the key. In `stream` and `alone`, a rejected key shows as `l-r=stale` or `l-r=loading`, because the request does not call LAPI; the Traefik log has the status ([How you notice an outage](../failure-modes.md#how-you-notice-an-outage)).
- `l=ok` in `stream` and `alone` means that the list in memory has no decision for the address. With `lapiUpdateMaxFailure: -1` the stream never counts as unhealthy, so that list can be old.
- `rl=ok` with the default buffered sliding window also covers a Redis outage, because each replica then counts on its own. ERROR `crowdsec ratelimit redis unavailable` in the Traefik log reports it.
- `as=ok` also covers an HTTP 200 without an action the plugin can read. An `appsecHost` that points to another web server can therefore look healthy.
- `as=fail` does not always mean that AppSec is down: `as-r=http-401` is a wrong key. With `as-r=bad-reply`, AppSec answered 403 without an action the plugin can read, which is always a ban, whatever the failure action, or its answer was cut.
- `block` with `a=pass` is a captcha that was let through: the visitor already solved it, or a `bypassCaptcha` rule matched. With the rule, its name is in `rules`.
- `rl=bypass` without `rules` is a request of the captcha page itself: its form or its widget.
- `rules` with `ok` on the check the rule skips means that the plugin did not apply the skip: the request path can be read in more than one way, or the request belongs to the AppSec challenge.
- `a=pass,r=appsec` is not a passed request. It is a page AppSec served with a custom action named `pass`.

## Verdicts that were only observed

A router or a check that [only observes](observe-before-enforcing.md) lets the request through, and its value ends with `m=observe`. Everything before it is what the header says when the same verdict is enforced, so a dashboard that counts `a` and `r` reads the same numbers in both cases:

| Situation | Header |
| --------- | ------ |
| CrowdSec bans the address, and only LAPI observes | `a=ban,r=lapi,o=CAPI,l=block,rl=ok,as=ok,ms=ok,m=observe` |
| The router observes, and both LAPI and the bucket `login` would have acted | `a=ban,r=lapi,o=CAPI,l=block,rl=block,as=ok,ms=ok,m=observe` |
| LAPI observes, and ModSec enforces and blocks | `a=ban,r=modsec,l=block,rl=ok,as=ok,ms=block` |
| AppSec observes and is down, and its failure action is `ban` | `a=ban,r=appsec-failure,l=ok,rl=ok,as=fail,as-r=down,ms=ok,m=observe` |
| The router observes, and the `ban` rule `deny-admin` matches | `a=ban,r=rules,rules=deny-admin,l=ok,rl=ok,as=ok,ms=ok,m=observe` |
| ModSec observes, and the body is over `modsecBodyLimit` | `a=error,r=body-too-large,l=ok,rl=ok,as=ok,m=observe` |
| The router observes, and no check would have acted | `a=pass,l=ok,rl=ok,as=ok,ms=ok` |

- `m=observe` is always the last key, and means that the plugin did not stop the request. Filter on it to separate what was stopped from what would have been.
- When several checks would have acted, `a` and `r` are those of the first one. The others show in their states.
- When a check that enforces answers later, the value is its own and has no `m`.
- A request that no check would have stopped has `a=pass` and no `m`.

## Limits

- **The visitor receives the header.** It shows which protections the router has and lacks, which are down, and the names of the rules that matched. To keep it in the log only, see [Keep the header in the log and hide it from visitors](#keep-the-header-in-the-log-and-hide-it-from-visitors).
- **Traefik's `headers` middleware cannot do that.** A `headers` middleware that removes the header removes it from the access log too. It does not remove it from a 101 (WebSocket) or 103 answer.
- **103 Early Hints.** When the application sends a 103, the header goes out with the 103 and is missing from the final response and from the log. With the setup that hides the header, the log has it.
- **Another sender of the same name.** An application that sends the same header name adds a second value next to the plugin's, and a block from the ModSecurity sidecar that carries the name replaces it. Choose a name nothing else sends.
- **Two plugin middlewares in a chain.** With the same header name, the value of the inner one stays.
- **Caches.** A cache or CDN in front of Traefik may store the header with a page. The cached page then shows the states of the request that filled the cache. This case is not tested.

A router with `bouncerEnabled: false` sends no header.

## Reference: keys and values

### Keys

| Key | Meaning | Present | Values |
| --- | ------- | ------- | ------ |
| `a` | What was done, or would have been done with `m=observe` | Always | `ban`, `captcha`, `error`, `pass`, `unknown`, or another action returned by AppSec |
| `r` | Why | Always, except with `a=pass`, where no check decided (`a=pass,r=trusted` is the exception) | [Reasons](#reasons) |
| `o` | Origin of the CrowdSec decision | With `r=lapi`, when the decision has an origin | `crowdsec`, `cscli`, `CAPI`, `lists:<name>` for a blocklist |
| `b` | Rate-limit bucket | With `r=ratelimit`, when a bucket answered | The bucket name |
| `rules` | Action rules that matched | When a rule matched | `<name>`, or several joined by `:`; `unknown` when the name has no character the header can hold |
| `l` | State of LAPI | When the request got as far as the check | [States](#states) |
| `rl` | State of the rate limit | When the request got as far as the check | [States](#states) |
| `as` | State of AppSec | When the request got as far as the check | [States](#states) |
| `ms` | State of ModSec | When the request got as far as the check | [States](#states) |
| `l-r`, `rl-r`, `as-r`, `ms-r` | Why that check failed | After `=fail`, always | [Failure causes](#failure-causes) |
| `m` | The verdict was [only observed](#verdicts-that-were-only-observed): the plugin did not stop the request | When a check that observes gave the verdict. Always last | `observe` |

### States

| `l`, `rl`, `as`, `ms` | The check |
| --------------------- | --------- |
| `ok` | Gave a verdict: allow. |
| `block` | Gave a verdict: block or challenge. |
| `fail` | Was needed and gave no verdict. |
| `backoff` | Was skipped by its backoff gate after repeated failures. |
| `bypass` | Was skipped on purpose: an action rule or, for the rate limit, a request of the captcha page itself. |
| `off` | Is not in use on this router. |

### Failure causes

| Cause | Meaning | `l-r` | `rl-r` | `as-r` | `ms-r` |
| ----- | ------- | :---: | :----: | :----: | :----: |
| `no-instance` | The router names an instance that no loaded middleware shares ([The connection is not there](../failure-modes.md#the-connection-is-not-there)). | Yes | Yes | Yes | Yes |
| `down` | The backend did not answer, or not in time. | Yes | | Yes | Yes |
| `http-<code>` | The backend answered with an HTTP status that is no verdict, for example `http-401`. | Yes | | Yes | Yes, 5xx |
| `bad-reply` | The backend answered, and the answer was cut or could not be read. | Yes | | Yes | |
| `redis` | Redis did not answer: the LAPI cache (`lapiRedisEnabled`) for `l-r`, the counters for `rl-r`. | Yes | Yes | | |
| `stale` | The list of decisions has none for the address, and its refreshes are failing (`stream` and `alone`). | Yes | | | |
| `loading` | The first list of decisions is not loaded yet (`stream` and `alone`). The request passes, whatever the failure action. | Yes | | | |

LAPI gives `down`, `http-<code>` and `bad-reply` only in `live` and `none`, where the request itself asks LAPI.

### Reasons

| With `a=` | `r=` |
| --------- | ---- |
| `ban` or `captcha` | `lapi`, `rules`, `ratelimit`, `appsec`, `lapi-failure`, `lapi-backoff`, `stream-unhealthy`, `cache-fail`, `ratelimit-failure`, `ratelimit-backoff`, `appsec-failure`, `appsec-backoff`, `modsec-failure`, `modsec-backoff` |
| `ban` | `modsec`, `captcha-downgrade`, `captcha-failure`, `captcha-backoff`, `appsec-challenge-empty`, `appsec-action-empty` |
| `captcha` | `challenge`, `solved`, `unchecked` |
| `error` | `client-disconnected`, `client-body-read`, `body-read-timeout`, `server-read-timeout`, `body-too-large`, `challenge-unanswered`, `client-address`, `unfinished` |
| `pass` | `trusted` |
| `unknown`, or another action returned by AppSec | `appsec` |

## Keep the header in the log and hide it from visitors

The plugin [traefik-swapheaders](https://github.com/david-garcia-garcia/traefik-swapheaders) moves a response header to the request before the response is sent. Traefik reads the request headers for the access log when the request ends, so the value is logged and the visitor does not get it.

```yaml
# Traefik static configuration
experimental:
  plugins:
    swapheaders:
      moduleName: github.com/david-garcia-garcia/traefik-swapheaders
      version: v1.0.0-beta.1

entryPoints:
  web:
    address: ":80"
    http:
      middlewares: # they run before the middlewares of every router
        - hide-verdict@file
        - drop-client-verdict@file

accessLog:
  format: json
  fields:
    headers:
      names:
        cs-remediation: keep
```

```yaml
# Traefik dynamic configuration, file provider
http:
  middlewares:
    hide-verdict:
      plugin:
        swapheaders:
          responseHeaderToRequestRegex: "^cs-remediation$"
    drop-client-verdict:
      headers:
        customRequestHeaders:
          cs-remediation: "" # removes a value sent by the client
```

In the JSON log, the value is in the field `request_Cs-Remediation` instead of `downstream_Cs-Remediation`.

- **Put `hide-verdict` outside every other middleware**, above all outside `retry` and `buffering`. These two copy the request, so behind them the visitor does not get the header, but the log does not have it either. The entry point is the simplest place.
- **Keep `drop-client-verdict`.** Without it, a value that the client sends stays in the log in front of the real one: `a=pass,forged=ok,a=ban,r=appsec`. It must run before the bouncer; directly after or directly before `hide-verdict` both work.
- **Ignore log lines without `RouterName`.** A request that matches no router runs no entry point middleware, so its line keeps a value sent by the client.
- **WebSocket.** The 101 answer of an upgrade still carries the header to the visitor, and its value is logged as `downstream_Cs-Remediation`.
- **Mirroring.** On a service with `mirroring` in its default mode, the mirrors receive the header with the copied request. The main service does not.

This setup is tested with Traefik v3.8.3 on Yaegi v1 and v2: requests that pass, blocks, `retry`, `buffering`, `compress` and `mirroring` in the chain, a 502, a 103, a WebSocket upgrade and server-sent events, which still arrive as they are sent.
