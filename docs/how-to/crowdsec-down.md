[Documentation](../README.md) › [How-to](README.md) › Choose what happens when CrowdSec is down

# Choose what happens when CrowdSec is down

`bouncerLapiFailureAction`, `bouncerAppsecFailureAction` and `bouncerModsecFailureAction` decide what happens when LAPI, AppSec or the ModSecurity sidecar cannot give an answer:

- `ban` (LAPI default) — block the request.
- `passthrough` (AppSec and ModSec default) — let it through. If LAPI is down, AppSec still checks the request.
- `captcha` — show a captcha. Requires a captcha on this router (`captchaEnabled: true` or a `captchaInstanceName`); without one, the middleware does not load.

`ban` keeps attackers out at the cost of blocking visitors during an outage; `passthrough` keeps the site up without that check. These settings go on each middleware that protects a router (`bouncerEnabled: true`), so a public site and an admin panel can choose differently.

Let everyone through when CrowdSec is down (fail open):

```yaml
bouncerAppsecBackOffAction: passthrough
bouncerAppsecFailureAction: passthrough
bouncerLapiBackOffAction: passthrough
bouncerLapiFailureAction: passthrough
```

Block whatever cannot be checked (fail closed):

```yaml
bouncerAppsecBackOffAction: ban
bouncerAppsecFailureAction: ban
bouncerLapiBackOffAction: ban
bouncerLapiFailureAction: ban
```

Set both actions of each pair. After repeated failures the plugin stops calling the backend for a few seconds, and during that time the backoff action applies instead of the failure action. With only one of the two set, the answer changes in the middle of the outage. For the ModSecurity sidecar, do the same with `bouncerModsecFailureAction` and `bouncerModsecBackOffAction`.

## When each action applies

With the [LAPI Redis cache](../failure-modes.md#the-lapi-redis-cache), a failed Redis read follows `bouncerLapiRedisFailureAction` instead, with the same three values (default `ban`).

When the LAPI failure action applies depends on the LAPI mode:

- **`stream` and `alone`.** The plugin keeps using the decisions it already has when LAPI is down. The failure action only applies to clients without a known decision, once more than `lapiUpdateMaxFailure` refreshes in a row have failed: from the first failed refresh with the default `0`, from the third with `2`, never with `-1`. `lapiUpdateMaxFailure` goes on the middleware that connects to LAPI. The backoff action is not used in these modes.
- **`live` and `none`.** A client that is not in the cache is looked up in LAPI on the request itself (`none` has no cache). If LAPI does not answer, the failure action applies to that request right away. `lapiUpdateMaxFailure` has no effect. The failed lookup is not cached: the next request asks LAPI again. After 5 lookups in a row that LAPI does not answer (a wrong key, 401 or 403, does not count), the backoff gate stops calling LAPI for `lapiUnhealthyBackOffPeriodSecs` (default 10), and lookups get `bouncerLapiBackOffAction` (default `ban`) at once instead of waiting for the timeout. In `live`, decisions already in the cache keep applying until they expire.

In every mode, the failure action also applies while the connection is not published yet, including right after startup or a reload.

AppSec and the ModSecurity sidecar have the same backoff gate (10 seconds by default), with their own backoff action, `bouncerAppsecBackOffAction` and `bouncerModsecBackOffAction` (default `passthrough`). See [When a WAF is down](../failure-modes.md#when-a-waf-is-down-failure-action-and-backoff).

What every leg does when its backend is down (LAPI per mode, the Redis cache, AppSec, ModSecurity, the rate-limit Redis, the captcha provider), and how you notice it, is in [When a dependency is down](../failure-modes.md).

## Check it

On a test installation, set `bouncerRemediationHeadersCustomName: cs-remediation` on the router, stop CrowdSec, and request a page:

```bash
docker stop crowdsec
curl -s -o /dev/null -D - https://app.example/
docker start crowdsec
```

In `stream`, wait for the next refresh to fail first (`lapiUpdateIntervalSeconds`, 60 seconds by default). In `live`, an address that LAPI answered for in the last minute still has its cached answer. With `ban`, the response is a 403 with `cs-remediation: a=ban,r=stream-unhealthy` (`stream`, `alone`), `a=ban,r=lapi-failure` or `a=ban,r=lapi-backoff` (`live`, `none`). With `passthrough` your application answers, without that header, or with `a=pass,l=failure,l-r=stream-unhealthy` (`stream`, `alone`), `a=pass,l=failure,l-r=unreachable` (`live`, `none`) or `a=pass,l=backoff` when [`bouncerRemediationHeadersLegStates`](../configuration.md#bouncerremediationheaderslegstates) is on (the states of the other checks follow). Test from an address that is not in `bouncerClientTrustedIps`, which skips every check.
