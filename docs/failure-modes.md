[Documentation](README.md) › When a dependency is down

# When a dependency is down

Every [leg](how-it-works.md#legs) depends on something outside Traefik: LAPI (or CAPI), AppSec, the ModSecurity sidecar, Redis, the captcha provider. This page says, for each one, what a request gets when it fails, which setting decides, what the defaults do, and how you see it. There is no global switch: each leg handles its own backend, and the other legs keep running.

- [At a glance](#at-a-glance)
- [Three rules shared by every leg](#three-rules-shared-by-every-leg)
- [LAPI](#lapi)
- [The LAPI Redis cache](#the-lapi-redis-cache)
- [When a WAF is down: failure action and backoff](#when-a-waf-is-down-failure-action-and-backoff)
- [What AppSec and ModSec count as a failure](#what-appsec-and-modsec-count-as-a-failure)
- [The rate-limit Redis](#the-rate-limit-redis)
- [The captcha provider](#the-captcha-provider)
- [The connection is not there](#the-connection-is-not-there)
- [A router that observes](#a-router-that-observes)
- [How you notice an outage](#how-you-notice-an-outage)

## At a glance

With the default settings:

| Backend down | What the request gets | Decided by | Default result |
| ------------ | --------------------- | ---------- | -------------- |
| LAPI, `stream` mode | Decisions already downloaded keep applying. Other clients pass until a refresh fails, then get the failure action. | [`bouncerLapiFailureAction`](configuration.md#bouncerlapifailureaction), [`lapiUpdateMaxFailure`](configuration.md#lapiupdatemaxfailure) | Ban clients without a known decision, from the first failed refresh. |
| LAPI, `live` / `none` mode | Each lookup LAPI does not answer gets the failure action. After repeated failures, LAPI is not called for a cooldown and lookups get the backoff action. In `live`, answers already cached keep applying until they expire. | `bouncerLapiFailureAction`, [`bouncerLapiBackOffAction`](configuration.md#bouncerlapibackoffaction), [`lapiUnhealthyBackOffPeriodSecs`](configuration.md#lapiunhealthybackoffperiodsecs) | Ban the first failures, then ban at once, without waiting for LAPI, for 10 seconds at a time. |
| CAPI, `alone` mode | As `stream`, also at startup. A failed refresh is retried after 60 seconds, not at the 2-hour interval. | `bouncerLapiFailureAction`, `lapiUpdateMaxFailure` | Ban clients without a known decision. |
| Redis cache of LAPI (`lapiRedisEnabled`) | No fallback to memory or to LAPI. Every failed read counts: down, slower than about 1 second, or an error answer (TLS, password). | [`bouncerLapiRedisFailureAction`](configuration.md#bouncerlapiredisfailureaction) | Ban (`a=ban,r=cache-fail`). |
| AppSec | The failure action; after repeated failures, AppSec is skipped for a cooldown and requests get the backoff action. | [`bouncerAppsecFailureAction`](configuration.md#bouncerappsecfailureaction), [`bouncerAppsecBackOffAction`](configuration.md#bouncerappsecbackoffaction), [`appsecUnhealthyBackOffPeriodSecs`](configuration.md#appsecunhealthybackoffperiodsecs) | Let requests through without AppSec, and stop calling it for 10 seconds at a time. |
| ModSecurity sidecar | The failure action; after repeated failures, the sidecar is skipped for a cooldown and requests get the backoff action. | [`bouncerModsecFailureAction`](configuration.md#bouncermodsecfailureaction), [`bouncerModsecBackOffAction`](configuration.md#bouncermodsecbackoffaction), [`modsecUnhealthyBackOffPeriodSecs`](configuration.md#modsecunhealthybackoffperiodsecs) | Let the request through without CRS, and stop calling the sidecar for 10 seconds at a time. |
| Redis of the rate limit | With the default sliding window, each Traefik replica keeps counting on its own. With `rateLimitSyncRate: 0` or `tokenBucket`, the failure action; after repeated failures, Redis is skipped for a cooldown. | [`rateLimitFailureAction`](configuration.md#ratelimitfailureaction), [`rateLimitSyncRate`](configuration.md#ratelimitsyncrate), [`rateLimitAlgorithm`](configuration.md#ratelimitalgorithm), [`rateLimitUnhealthyBackOffPeriodSecs`](configuration.md#ratelimitunhealthybackoffperiodsecs), [`rateLimitBackOffAction`](configuration.md#ratelimitbackoffaction) | Limit per replica instead of across replicas. |
| Redis of the captcha (`captchaGateMode: ip`) | A visitor who is due a captcha gets the failure action; after repeated failures, Redis is skipped for a cooldown and they get the backoff action. Other visitors are not affected. | [`captchaRedisFailureAction`](configuration.md#captcharedisfailureaction), [`captchaRedisBackOffAction`](configuration.md#captcharedisbackoffaction), [`captchaRedisUnhealthyBackOffPeriodSecs`](configuration.md#captcharedisunhealthybackoffperiodsecs) | Serve the captcha, also to visitors who already solved it. |
| Captcha provider | A visitor who submits the captcha gets the captcha page again. Nobody passes the captcha, nobody is banned for it. | [`captchaSiteverifyHttpTimeout`](configuration.md#captchasiteverifyhttptimeout) | Captcha'd visitors stay blocked until the provider answers. |
| A connection no loaded middleware shares | LAPI, AppSec and ModSec apply their failure action; a captcha becomes a ban; the rate limit lets the request through. | The same failure actions | Ban on LAPI, pass on AppSec, ModSec and the rate limit. |

**A router's failure action does not cover the cooldown.** While a gate backs off, each router gets its backoff action, not its failure action. A router with `bouncerModsecFailureAction: ban` (or `captcha`) lets requests through without CRS during the cooldown, because `bouncerModsecBackOffAction` defaults to `passthrough`: set `bouncerModsecBackOffAction` to the same value on that router to keep it closed. A router with `bouncerLapiFailureAction: passthrough` bans during the cooldown, because `bouncerLapiBackOffAction` defaults to `ban`: set `bouncerLapiBackOffAction: passthrough` on that router to keep it open. Each gate's cooldown is set on the middleware that connects to that backend (`lapiUnhealthyBackOffPeriodSecs`, `appsecUnhealthyBackOffPeriodSecs`, `modsecUnhealthyBackOffPeriodSecs`, 10 seconds by default); `0` turns that gate off. The rate-limit gate works the same way, with `rateLimitBackOffAction` and `rateLimitUnhealthyBackOffPeriodSecs`, both on the middleware that connects. So does the captcha gate, with `captchaRedisBackOffAction` and `captchaRedisUnhealthyBackOffPeriodSecs`.

## Three rules shared by every leg

**1. A failure action is set per leg, and in most legs per router.** It is one of `ban`, `passthrough`, or `captcha`:

| Leg | Setting | Default | Where it is set |
| --- | ------- | ------- | --------------- |
| LAPI | `bouncerLapiFailureAction` | `ban` | Each router |
| LAPI Redis cache | `bouncerLapiRedisFailureAction` | `ban` | Each router |
| AppSec | `bouncerAppsecFailureAction` | `passthrough` | Each router |
| ModSec | `bouncerModsecFailureAction` | `passthrough` | Each router |
| Rate limit | `rateLimitFailureAction` | `passthrough` | The middleware with `rateLimitEnabled`, for every router that uses the policy |

- `ban` serves the ban page with `bouncerRemediationStatusCode` (default 403), not the 429 of the rate limit, and no `Retry-After`.
- `passthrough` continues with the next check: a LAPI outage still leaves the rate limit, AppSec and ModSec in front of your application.
- `captcha` serves this router's captcha. A router without a usable captcha serves the ban page instead (`a=ban,r=captcha-downgrade`). A request that a [`bypassCaptcha`](how-to/captcha-off-api-routes.md) rule matches, or a visitor who already solved the captcha, goes through. For the LAPI, AppSec and ModSec actions, a middleware with neither `captchaEnabled: true` nor a `captchaInstanceName` does not load: the error is `captcha requires a captcha instance name`.

Two routers on the same LAPI, AppSec or ModSec connection can choose differently: for example `passthrough` on the public site and `ban` on the admin.

The legs with a backoff gate (rule 3) have a second action, the **backoff action**, used while the gate skips the backend. Same values, same meaning, set in the same place as the failure action:

| Leg | Setting | Default |
| --- | ------- | ------- |
| LAPI, `live` and `none` | `bouncerLapiBackOffAction` | `ban` |
| AppSec | `bouncerAppsecBackOffAction` | `passthrough` |
| ModSec | `bouncerModsecBackOffAction` | `passthrough` |
| Rate limit, `rateLimitSyncRate: 0` or `tokenBucket` | `rateLimitBackOffAction` | `passthrough` |

A router whose backoff action is stricter than its failure action (`passthrough` < `captcha` < `ban`) logs WARN `crowdsec bouncer backoff action stricter than failure action` each time the middleware loads, with `leg`, `failureAction` and `backOffAction`. For example `bouncerLapiFailureAction: passthrough` with the default `bouncerLapiBackOffAction: ban` bans during a long LAPI outage; set `bouncerLapiBackOffAction: passthrough` to fail open all the way.

**2. A failure is not a verdict.** A failure is the backend giving no answer: unreachable, a timeout, a 5xx, a connection not published. A block is an answer, and never applies the failure action: AppSec saying `ban`, the sidecar answering 3xx or 4xx, a LAPI ban decision. The client side is neither: a client that disconnects or sends a body that cannot be read gets HTTP 499 `a=error,r=client-disconnected` or HTTP 400 `a=error,r=client-body-read`, and an upload cut by the entry point `readTimeout` gets `a=error,r=server-read-timeout`, with no ban and no failure action.

**3. LAPI in `live` / `none`, the WAFs and the rate limit back off.** LAPI in `live` and `none`, AppSec, ModSec, and the rate limit with `rateLimitSyncRate: 0` or `tokenBucket` can stop calling a backend that keeps failing (the [backoff gate](#when-a-waf-is-down-failure-action-and-backoff)). While the gate skips the backend, the request gets the backoff action, not the failure action. The others have no gate. LAPI in `stream` and `alone` is never called by a request. The default rate limit (buffered sliding window) counts locally while Redis is down. Each submitted captcha calls the provider again, bounded by its timeout.

## LAPI

How LAPI's outage reaches a request depends on [`lapiMode`](decisions.md#which-mode-to-use). The timeout of one lookup on the request path is [`lapiHttpTimeout`](configuration.md#lapihttptimeout) (default `2s`); stream pulls, CAPI calls, and the metrics push use [`lapiStreamTimeout`](configuration.md#lapistreamtimeout) (default `60s`). [Choose what happens when CrowdSec is down](how-to/crowdsec-down.md) is the short how-to.

**`stream`.** Requests never call LAPI; they are checked against the decisions in memory.

- The plugin refreshes the decisions every [`lapiUpdateIntervalSeconds`](configuration.md#lapiupdateintervalseconds) (default 60), counted from the end of the previous refresh. After a failed refresh, the next one is 60 seconds later, or one interval if that is shorter.
- A failed refresh changes nothing in memory. Decisions already downloaded keep applying until each one expires. Range decisions have no expiry in the plugin: they apply until a refresh that succeeds removes them.
- After `lapiUpdateMaxFailure` + 1 failed refreshes in a row (the first one, with the default `0`), the stream is **unhealthy**: a client with no known decision gets `bouncerLapiFailureAction`, with the verdict header `stream-unhealthy` (`a=ban,r=stream-unhealthy`, `a=captcha,r=stream-unhealthy`). `-1` never marks the stream unhealthy, so unknown clients keep passing.
- The first refresh that succeeds marks the stream healthy again and downloads the full decision list.
- The middleware loads even when LAPI is down at startup. Until the first refresh fails (up to `lapiStreamTimeout`), unknown clients pass.

**`live`.** Each new client is looked up in LAPI on its request, and the answer is cached for [`lapiDefaultDecisionSeconds`](configuration.md#lapidefaultdecisionseconds) (default 60).

- A lookup LAPI does not answer gets `bouncerLapiFailureAction` right away, with the verdict header `lapi-failure`. It is not cached: the client's next request asks LAPI again.
- After 5 such lookups in a row, the [backoff gate](#when-a-waf-is-down-failure-action-and-backoff) stops calling LAPI for [`lapiUnhealthyBackOffPeriodSecs`](configuration.md#lapiunhealthybackoffperiodsecs) (default 10). A lookup that needs LAPI then gets [`bouncerLapiBackOffAction`](configuration.md#bouncerlapibackoffaction) (default `ban`) at once, with the verdict header `lapi-backoff`, instead of waiting up to `lapiHttpTimeout`. Nothing is cached. When the cooldown ends, one lookup calls LAPI again; if LAPI answers, every lookup calls it again.
- For the gate, a failure is a timeout, a refused connection, a DNS or TLS error, a 5xx (including a 502, 503 or 504 from a proxy in front of LAPI), a 429, or a response that cannot be read. A 401 or 403 (a wrong `lapiKey`) and an answer that cannot be parsed still get the failure action, but do not count: LAPI answered.
- `lapiUnhealthyBackOffPeriodSecs: 0` turns the gate off: every lookup calls LAPI and every failure gets the failure action. The gate is set on the middleware that connects to LAPI and shared by every router that uses that connection; the backoff action is per router.
- A cached answer, including "not banned", keeps applying until it expires, without asking LAPI. During an outage, clients seen in the last minute keep their last answer.
- With [`bouncerDecisionScopeHeaders`](configuration.md#bouncerdecisionscopeheaders), each mapped header is one more lookup, and each one goes through the gate. When one of them fails and no other lookup found a ban or a captcha, the failure action applies; when the gate skipped it, the backoff action applies. A ban or a captcha found by any lookup wins over both.

**`none`.** Like `live`, without a cache: every request asks LAPI, every request LAPI does not answer gets the failure action, and the same gate applies.

**`alone`.** The decisions come from CAPI, without a local CrowdSec.

- The plugin logs in to CAPI when the middleware loads. If CAPI cannot be reached then, it logs ERROR `startStream:getToken` and the middleware still loads. Each refresh logs in first while it has no token.
- CAPI outages, at startup or later, behave as in `stream`: from the first failed refresh (with the default `lapiUpdateMaxFailure`), clients without a known decision get `bouncerLapiFailureAction` (`stream-unhealthy`).
- The refresh interval is fixed at 2 hours in this mode. After a failed refresh the next try is 60 seconds later, and the first refresh that succeeds goes back to 2 hours.

`stream` and `alone` build no backoff gate and ignore `lapiUnhealthyBackOffPeriodSecs` and `bouncerLapiBackOffAction`: requests never call LAPI there, and `lapiUpdateMaxFailure` already decides when the stream is unhealthy.

## The LAPI Redis cache

With [`lapiRedisEnabled`](configuration.md#lapiredisenabled), LAPI decisions are kept in Redis instead of memory (see [Cache](decisions.md#cache)). Every request in `live`, `stream` and `alone` reads Redis. There is no fallback: not to memory, not to LAPI.

A failed read gets [`bouncerLapiRedisFailureAction`](configuration.md#bouncerlapiredisfailureaction) (default `ban`), whatever the cause: Redis cannot be reached (connection refused, no connection available), answers in more than about 1 second, or answers with an error (TLS rejected, wrong or missing password).

- `ban`: the ban page, verdict header `a=ban,r=cache-fail`, reason `TECHNICAL_ISSUE`.
- `captcha`: the captcha page, verdict header `a=captcha,r=cache-fail`.
- `passthrough`: the LAPI check is skipped and the request goes on to the next checks. Bans stored in Redis do not apply.

Writes are not retried. In `stream` and `alone`, a decision that cannot be written to Redis is lost: the refresh still counts as successful, the log has only ERROR `redis:msetex`, `redis:set` or `redis:delete`, and later refreshes carry only what changed. The same happens when Redis restarts empty. Those clients pass until the next full download, which happens when Traefik restarts or after the stream was unhealthy. After an outage of this Redis, restart Traefik. In `live`, a lost answer is looked up again.

- `bouncerLapiFailureAction` does not apply to a Redis outage.
- Reads go to [`lapiRedisReadHosts`](configuration.md#lapiredisreadhosts) in turn, and do not fall back to the primary.
- Each failed read logs ERROR `serveLAPI:Get`, once per request.

## When a WAF is down: failure action and backoff

Both WAF checks follow the same two rules. LAPI in `live` and `none` uses the same backoff gate (see [LAPI](#lapi)), and so does the rate limit when it calls Redis on every request (see [The rate-limit Redis](#the-rate-limit-redis)).

**Failure action.** When the WAF gives no verdict (unreachable, timeout, 5xx, or no connection published yet), the router applies its failure action: `ban`, `passthrough`, or `captcha`.

| | AppSec | ModSec |
| --- | --- | --- |
| Setting (per router) | `bouncerAppsecFailureAction` | `bouncerModsecFailureAction` |
| Default | `passthrough` | `passthrough` |
| Verdict header | `a=ban,r=appsec-failure` / `a=captcha,r=appsec-failure` | `a=ban,r=modsec-failure` / `a=captcha,r=modsec-failure` |

**Backoff gate.** Without it, every request during an outage waits for the timeout and then gets the failure action. With it, the plugin stops calling a WAF that keeps failing, and the router answers with its backoff action instead:

![Animated diagram. The gate has three states: healthy, skipping and probe.](../.assets/diagrams/backoff.svg)

- **Healthy**: every request calls the WAF. A failure gets the failure action.
- **Skipping**, after 5 failures in a row or failures above about 30% of requests: the WAF is not called, and requests get the backoff action.
- **Probe**, when the cooldown has elapsed: the next request calls the WAF. If the WAF answers, the gate is healthy again; if it fails, it goes back to skipping.

| | AppSec | ModSec |
| --- | --- | --- |
| Cooldown (on the connecting middleware) | `appsecUnhealthyBackOffPeriodSecs` | `modsecUnhealthyBackOffPeriodSecs` |
| Default cooldown | `10` (on) | `10` (on) |
| Backoff action (per router) | `bouncerAppsecBackOffAction` | `bouncerModsecBackOffAction` |
| Default backoff action | `passthrough` | `passthrough` |
| Verdict header while skipping | `a=ban,r=appsec-backoff` / `a=captcha,r=appsec-backoff` | `a=ban,r=modsec-backoff` / `a=captcha,r=modsec-backoff` |

- While the gate skips a WAF, the WAF is not called and the router applies its backoff action. With the default `passthrough`, requests continue as if that WAF were not configured. The other checks still run, so with both WAFs on one router, an AppSec outage still leaves CRS in front of your application, and the other way round.
- A failed request before the trip still gets the failure action. To answer the whole outage the same way, set the backoff action to the same value as the failure action (for example both `ban`): the WAF is then not called during the cooldown, and nobody waits for the timeout. To call the WAF on every request instead, set the cooldown to `0`.
- The trip rule is fixed: each failure spends one unit of a budget of 5, each answered request earns back part of one.
- One line per transition, not one per request: `crowdsec appsec backoff started` / `crowdsec modsec backoff started` / `crowdsec lapi backoff started` (WARN, with `retryIn`), and `crowdsec appsec backoff ended` / `crowdsec modsec backoff ended` / `crowdsec lapi backoff ended` (INFO) when a probe succeeds. Alert on the WARN line.

The real-stack tests stop the backend container, check each step above, start it again, and check the recovery: `tests/e2e/real/waf_backoff.Tests.ps1` for the WAFs, `tests/e2e/real/lapi_backoff.Tests.ps1` for LAPI in `live`.

## What AppSec and ModSec count as a failure

| Answer | AppSec | ModSec |
| ------ | ------ | ------ |
| Allow | HTTP 200 with no action or `allow` | 2xx |
| Block (a verdict, never the failure action) | HTTP 403, or a 200 whose action is `ban`, `captcha` or a challenge. A 403 AppSec sends without a readable action is still a ban (`a=ban,r=appsec-failure`), even with `passthrough`. | 3xx or 4xx, including a 413 of the sidecar's own body limit |
| Failure (the failure action, and one failure for the backoff gate) | 500 and any status other than 200, 401 and 403; a timeout; a refused connection, a DNS or TLS error; a response that cannot be read | 5xx; a timeout; a refused connection, a DNS or TLS error |
| Failure that does not count for the gate | HTTP 401 (a wrong `appsecKey`): the failure action applies on every request, and the gate stays closed, because the listener answered | — |
| Body over the limit (not a failure) | Over `appsecBodyLimit`: AppSec is called with only the first bytes, up to the limit | Not called. Over [`modsecBodyLimit`](configuration.md#modsecbodylimit): HTTP 413 to the client, without the failure action, also while the gate skips the sidecar |
| Not called, HTTP 400 | A body without `Content-Length` that does not arrive within [`appsecBodyReadTimeout`](configuration.md#appsecbodyreadtimeout) (`a=error,r=body-read-timeout`) | A body without `Content-Length` that does not arrive within [`modsecBodyReadTimeout`](configuration.md#modsecbodyreadtimeout) (`a=error,r=body-read-timeout`) |

The failure action covers only a WAF that gave no verdict. The client's own body never triggers it. A body without `Content-Length` (HTTP/1.1 chunked, or HTTP/2 and HTTP/3 without the header) is read and inspected like any other, so leaving out `Content-Length` does not skip inspection on either WAF. If it does not arrive within that WAF's read timeout, the request is blocked with HTTP 400, whatever the failure action says, and also while the gate skips that WAF (the body is read before the gate, so the backoff action does not apply either). A body that never ends (gRPC client streaming, for example) is blocked too, unless it goes over the body limit first: AppSec then inspects the first bytes and lets the rest through, and ModSec answers HTTP 413. See [Run streaming request bodies through the WAF legs](how-to/streaming-request-bodies.md).

**The gate in detail.**

- One gate per connection, not per router: every router that uses the same `lapiInstanceName` (in `live` or `none`), `appsecInstanceName`, `modsecInstanceName` or `rateLimitInstanceName` shares it, so failures seen by one router make it skip the backend for all of them. The backoff action stays per router, except for the rate limit. Each Traefik replica has its own gate.
- The budget: each failure spends one unit out of 5, each answered request earns back 0.3/0.7 of one. Five failures in a row trip it from a full budget; a steady failure rate above about 30% trips it over time. The request that spends the last unit still gets the failure action; skipping starts with the next one.
- The probe: when the cooldown ends, one request calls the backend; the others keep skipping until it answers. A probe that answers closes the gate with a full budget. A probe that fails starts another cooldown, without a new log line.
- The cooldown does not grow: every trip waits the same `*UnhealthyBackOffPeriodSecs`.
- A gate that sees no request for 60 seconds is forgotten: the next request calls the backend as if it were healthy, with a full budget. No ended line is logged for a forgotten gate, and its next trip logs the started line again.
- A reload keeps the gate when the connection is kept. Changing the cooldown, the host, the timeout or the body limit opens a new connection with a closed gate. Changing only a router's failure or backoff action keeps it.

**Both WAFs on one router.** They run one after the other (AppSec first) and fail independently. With AppSec's gate skipping, ModSec still inspects the request, and the other way round. With AppSec down and `bouncerAppsecFailureAction: ban`, the ban answers before ModSec runs. With ModSec down and `bouncerModsecFailureAction: ban`, an AppSec allow does not save the request.

## The rate-limit Redis

The full behavior, per algorithm and sync mode, is in [Rate limit › When Redis is down](rate-limit.md#when-redis-is-down). In short:

| Policy | Redis down |
| ------ | ---------- |
| `slidingWindow` with the default `rateLimitSyncRate: 200ms` | Not a failure. Each replica keeps counting on its own, from zero for a counter it had not read yet, and answers a client over the limit on that replica: the limit holds per replica, so with N replicas a client can get up to N times the limit. It stops calling Redis for one sync interval after a failure, then tries again. `rateLimitFailureAction` and `rateLimitBackOffAction` do not apply. |
| `slidingWindow` with `rateLimitSyncRate: 0` | `rateLimitFailureAction`, until the backoff gate trips; then `rateLimitBackOffAction` (default `passthrough`) for `rateLimitUnhealthyBackOffPeriodSecs` (default 10) at a time, without calling Redis. |
| `tokenBucket` | Same as `rateLimitSyncRate: 0`. |
| Any policy, Redis slower than 250 ms for the whole request | `rateLimitFailureAction` for the buckets reached after those 250 ms, even when an earlier `captcha` bucket was already over its limit. |

- The middleware with `rateLimitEnabled` loads even when Redis is down at startup; the outage shows on the first request.
- So `rateLimitFailureAction: ban` does not make the default policy fail closed: with the buffered sliding window, an unreachable Redis only loses the count across replicas. To fail closed, also set `rateLimitSyncRate: 0` or use `tokenBucket`. The middleware with `rateLimitEnabled` says so at load: with `ban` or `captcha` on the buffered sliding window it logs WARN `crowdsec ratelimit failure action does not apply to a redis outage` once, and still loads.
- When Redis restarts empty, sliding windows start from zero and token buckets start full: for one window, the limit is not enforced across what was counted before.
- The backoff gate is the WAF gate described in [When a WAF is down](#when-a-waf-is-down-failure-action-and-backoff), with [`rateLimitUnhealthyBackOffPeriodSecs`](configuration.md#ratelimitunhealthybackoffperiodsecs) as cooldown: the same budget of 5, the same probe, the same lines (WARN `crowdsec ratelimit backoff started` with `retryIn`, INFO `crowdsec ratelimit backoff ended`). There is one gate per middleware with `rateLimitEnabled`, shared by every router that names it. A skipped request does not call Redis, so after the trip requests stop waiting up to 250 ms each. `0` turns it off. A Redis that rejects the password does not trip it: the failure action keeps answering.
- With `rateLimitFailureAction: ban` or `captcha` and the default `rateLimitBackOffAction: passthrough`, an outage is closed for the first failures and open during each cooldown. The middleware with `rateLimitEnabled` logs WARN `crowdsec bouncer backoff action laxer than failure action` once at load; set `rateLimitBackOffAction` to the same value to keep the outage closed.
- A Redis error that reaches the plugin logs ERROR `crowdsec ratelimit redis unavailable` (`traefikName` and `instanceName` of the middleware with `rateLimitEnabled`, `host`, `error`) at most every 5 seconds, as ModSec does, with or without the gate. Each failing request also logs DEBUG `serveRateLimit`.
- With the buffered sliding window there is no gate: each replica answers from its own count, so the limit holds per replica instead of across replicas until Redis is back. Each replica logs the same ERROR, at most every 5 seconds, while its counter reports the outage, with `since` (when that replica first failed to reach Redis) and a `detail` saying the limit holds per replica. The line comes from counted requests: a replica that counts nothing logs nothing. The details (counts that start from zero, hits written back when Redis returns, why there is no gate) are in [Rate limit › When Redis is down](rate-limit.md#when-redis-is-down).

## The captcha Redis

Only with [`captchaGateMode: ip`](captcha.md#cookie-or-ip). The plugin asks this Redis only when a visitor is due a captcha, so an outage does not touch anyone else. Each question has 250 ms.

| Action | During the outage | Choose it when |
| ------ | ----------------- | -------------- |
| `captcha` (default) | The captcha on every request, also right after solving it. Nobody who is due a captcha gets in. | The captcha protects something and a short block is acceptable |
| `passthrough` | The visitor continues as if they had solved it, bots included. | Availability matters more than the captcha |
| `ban` | The ban page (`a=ban,r=captcha-failure` or `a=ban,r=captcha-backoff`) | Visitors should not solve a captcha that cannot let them in |

Set [`captchaRedisFailureAction`](configuration.md#captcharedisfailureaction) and [`captchaRedisBackOffAction`](configuration.md#captcharedisbackoffaction) to the same value: the first answers until the gate trips, the second while it skips Redis. A captcha form that a visitor posts during `passthrough` is still checked with the provider and does not reach the application.

## The captcha provider

The plugin calls the provider only when a visitor submits the captcha form, never to show the page. The call has its own timeout, [`captchaSiteverifyHttpTimeout`](configuration.md#captchasiteverifyhttptimeout) (default `10s`), and is not retried.

When the provider does not answer, answers with an error page, or answers something that is not JSON, the visitor gets the captcha page again (HTTP 200) and can try once more. The visitor is not let through and not banned. Only a valid `success: true` counts as solved.

- Visitors who already solved a captcha keep passing for [`captchaGracePeriodSeconds`](configuration.md#captchagraceperiodseconds): their pass is a signed cookie, or an entry in Redis with [`captchaGateMode: ip`](captcha.md#cookie-or-ip). Neither is checked with the provider.
- A failure action set to `captcha` therefore blocks during a provider outage too: the visitor can see the captcha but cannot solve it.
- A submit the provider cannot decide logs WARN `captcha:ServeHTTP:validate` with the reason in `error`, at most once every 5 seconds: the transport error for an unreachable provider or a timeout; `siteverify: status <code>, content type "<type>"` when the provider answers a body that is not `application/json`, or a status outside 2xx and 4xx; `siteverify: decode response: ...` when a JSON answer cannot be decoded. The secret, the token and the response body are not logged. Those `siteverify:` reasons apply to hCaptcha, reCAPTCHA, Turnstile and `custom`; reCAPTCHA Enterprise and EU CAPTCHA log the same line with their own reasons (for example `enterprise: status 500`, `eucaptcha: empty body`).
- With hCaptcha, reCAPTCHA, Turnstile and `custom`, a 4xx JSON answer is a refused token, not a failure, whatever `success` says: the visitor gets the captcha page again. The plugin logs `captcha:ServeHTTP:rejected:<code>` at most once every 5 seconds per code, at WARN when the site owner has to fix something (for example `SECRET_INVALID` for a wrong `captchaSecretKey`) and at INFO otherwise. The codes are under [`captchaFilePath`](configuration.md#captchafilepath).
- With reCAPTCHA Enterprise and EU CAPTCHA, a 4xx means that the provider refused the plugin's own request: the page shows `VERIFIER_CONFIG`, and the plugin logs WARN `captcha:ServeHTTP:validate`.

## The connection is not there

A router that names an instance no loaded middleware shares runs that leg without a connection. That happens with a typo in the name, before the middleware that connects is loaded (at startup, on a reload, or from another provider), and after it is removed from the configuration (once [`reclaimGraceSeconds`](configuration.md#reclaimgraceseconds) runs out).

| Leg | What the request gets | Verdict header (`r=`) | [Leg state](how-to/verdict-in-access-logs.md#the-state-of-every-check) | Log |
| --- | --------------------- | --------------------- | --------- | --- |
| LAPI | `bouncerLapiFailureAction` (default ban) | `lapi-failure`; `a=pass` without `r=` when the action is `passthrough` | `l=fail,l-r=no-instance` | WARN `crowdsec bouncer connection unavailable` once per router build, INFO `crowdsec bouncer connection available` when it is back |
| AppSec | `bouncerAppsecFailureAction` (default pass) | `appsec-failure`; `a=pass` without `r=` when the action is `passthrough` | `as=fail,as-r=no-instance` | WARN `crowdsec bouncer connection unavailable` once per router build, INFO `crowdsec bouncer connection available` when it is back |
| ModSec | `bouncerModsecFailureAction` (default pass) | `modsec-failure`; `a=pass` without `r=` when the action is `passthrough` | `ms=fail,ms-r=no-instance` | WARN `crowdsec bouncer connection unavailable` once per router build, INFO `crowdsec bouncer connection available` when it is back |
| Captcha | Any captcha this router should serve becomes a ban | `captcha-downgrade` | None of its own: the check that asked for the captcha keeps its state | WARN `crowdsec bouncer connection unavailable` once per router build, INFO `crowdsec bouncer connection available` when it is back; ERROR `crowdsec bouncer rate limit captcha unavailable` at most every 5 seconds when the rate limit asks for the captcha |
| Rate limit | Passes: nothing is counted, no failure action | None: `a=pass` | `rl=fail,rl-r=no-instance` | WARN `crowdsec bouncer connection unavailable` once per router build, INFO `crowdsec bouncer connection available` when it is back |

The rate limit differs because its failure action is part of the policy, and without the middleware that holds the policy there is none to apply.

The connection lines carry `traefikName` (the router's middleware), `leg` (`lapi`, `ratelimit`, `appsec`, `modsec` or `captcha`) and `instanceName` (the name it looks for); the INFO line also carries the `incarnation` it bound. They are logged when the connection goes missing, never per request. Traefik rebuilds routers on a reload, and each build logs its own lines: a build that finds the connection missing logs the WARN again, and a build that finds it there logs neither line. A router that Traefik builds before the middleware that connects (at startup, or on a reload that builds it first) logs the WARN, then the INFO as soon as the connection is there.

A misspelled `lapiInstanceName` bans every request of that router with the default failure action. A misspelled `appsecInstanceName` or `modsecInstanceName` lets every request through unchecked by that WAF: the verdict header says `a=pass` with `as=fail,as-r=no-instance` or `ms=fail,ms-r=no-instance`. In each case the WARN `crowdsec bouncer connection unavailable` with that `instanceName` is logged each time the router is built, and no INFO follows it. When you add a router, look for that line, or set `bouncerRemediationHeadersCustomName` and check its first responses. [Share connections between routers](middleware-architecture.md) shows how to keep the window after startup short.

## A router that observes

With [`bouncerObserveOnly`](configuration.md#bouncerobserveonly), or the setting of one check, a failure or backoff action `ban` or `captcha` does not stop the request either. The verdict header says what the action would have done, with `m=observe` at the end: `a=ban,r=lapi-failure,l=fail,l-r=down,rl=ok,as=ok,ms=ok,m=observe`. See [Observe before enforcing](how-to/observe-before-enforcing.md).

## How you notice an outage

| Backend | Log at the default `INFO` level | Verdict header | CrowdSec metric origin |
| ------- | ------------------------------- | -------------- | ---------------------- |
| LAPI (`stream`, `alone`) | WARN `handleStreamTicker` per failed refresh; INFO `crowdsec stream became unhealthy` and ERROR `handleStreamTicker:error` once; INFO `crowdsec stream became healthy` on recovery | `stream-unhealthy` | `plugin:tech_streamfail` |
| LAPI (`live`, `none`) | WARN `crowdsec lapi backoff started` and INFO `crowdsec lapi backoff ended` per trip; nothing per failed IP lookup (DEBUG `serveLAPI:LiveLookup`); WARN `handleNoStreamCache:scopeQuery` per failed lookup of a mapped header (`bouncerDecisionScopeHeaders`) | `lapi-failure`, `lapi-backoff` | `plugin:lapi_failure` |
| LAPI Redis cache | ERROR `serveLAPI:Get` per request; ERROR `redis:msetex`, `redis:set` or `redis:delete` for a failed write | `cache-fail` | `plugin:tech_cachefail` |
| AppSec | ERROR `appsecQuery:unreachable` per unreachable call, with the transport error in `error`; INFO `appsecQuery:failure` at most every 5 seconds for a 500 (`statusCode`), and per response-body read error (`error`); WARN `Remediation component is not authenticated.` for a 401 (a wrong `appsecKey`) and WARN `The remediation component returned an unexpected status code` for any other status, each at most every 5 seconds; WARN `crowdsec appsec backoff started` and INFO `crowdsec appsec backoff ended` per trip | `appsec-failure`, `appsec-backoff` | `plugin:appsec_failure` |
| ModSec | ERROR `crowdsec modsec sidecar unavailable`, debounced, with `reason` plus the transport error in `error` or the `statusCode`; WARN `crowdsec modsec backoff started` and INFO `crowdsec modsec backoff ended` per trip | `modsec-failure`, `modsec-backoff` | `plugin:modsec_failure` |
| Rate-limit Redis | ERROR `crowdsec ratelimit redis unavailable`, debounced; WARN `crowdsec ratelimit backoff started` and INFO `crowdsec ratelimit backoff ended` per trip, with `rateLimitSyncRate: 0` or `tokenBucket`. With the default buffered sliding window, the same ERROR with `since` while each replica counts locally. WARN `crowdsec ratelimit failure action does not apply to a redis outage` at load for `ban` or `captcha` on the buffered sliding window | `ratelimit-failure`, `ratelimit-backoff` | `plugin:ratelimit_failure` |
| Captcha Redis (`captchaGateMode: ip`) | ERROR `crowdsec captcha redis unavailable` at most every 5 seconds, with the reason in `error`; WARN `crowdsec captcha redis backoff started` and INFO `crowdsec captcha redis backoff ended` per trip | `captcha-failure`, `captcha-backoff` with the action `ban` | None of its own: the origin of the check that asked for the captcha |
| Captcha provider | WARN `captcha:ServeHTTP:validate` at most every 5 seconds while submits fail (unreachable, 5xx, non-JSON, undecodable JSON), with the reason in `error`; WARN `captcha:ServeHTTP:rejected:<code>` at most every 5 seconds per code when the keys or the domain are wrong (`SECRET_INVALID`, `KEY_MISMATCH`, …) | None | None |

- The verdict header is only sent when [`bouncerRemediationHeadersCustomName`](configuration.md#bouncerremediationheaderscustomname) is set. The reasons in the table need a failure or backoff action `ban` or `captcha`. With `passthrough` the value starts with `a=pass`, and the state of the check that gave no verdict is `fail` with its cause (`as=fail,as-r=down`), or `backoff`. See [See the verdict in access logs](how-to/verdict-in-access-logs.md).
- A backoff answer counts under its leg's failure origin (`plugin:lapi_failure`, `plugin:appsec_failure`, `plugin:modsec_failure`, `plugin:ratelimit_failure`); only the verdict header tells `-backoff` from `-failure`.
- In every LAPI mode, a metrics report that LAPI does not accept logs ERROR `handleMetricsTicker:reportMetrics`, once per `lapiMetricsUpdateIntervalSeconds` (default 10 minutes). The counts are kept and sent with the next report.
- Metrics are reported to CrowdSec only by a router that has a LAPI connection. A failure counts as a dropped request only when its action is `ban` or `captcha`; with `passthrough` the request counts only as processed. See [CrowdSec metrics](how-to/metrics.md).
- The ban template gets `{{ .RemediationReason }}`: `TECHNICAL_ISSUE` for an unhealthy stream or a Redis cache failure whose action is `ban` (`LAPI` when the action is `captcha` and the router serves a ban instead), `LAPI`, `APPSEC`, `MODSEC` or `RATE_LIMIT` for the failure or backoff action of that leg. See [Put a request id on the ban page](how-to/request-id-on-ban-page.md).
- On Yaegi v2, the plugin's log lines appear only when Traefik runs with `log.level: DEBUG` (see [`logLevel`](configuration.md#loglevel)).
- Alert on the WARN backoff lines (LAPI, AppSec, ModSec, rate limit, captcha Redis), on the `stream became unhealthy` line, on `crowdsec ratelimit redis unavailable`, and on a WARN `crowdsec bouncer connection unavailable` that no INFO `crowdsec bouncer connection available` follows within a few seconds (see [The connection is not there](#the-connection-is-not-there)). The INFO can be missing when a reload rebuilds the router after the connection is back; the verdict header then no longer says `no-instance`. For LAPI failures in `live` or `none` that do not trip the gate, alert on the metric or on the verdict header in your access logs.
