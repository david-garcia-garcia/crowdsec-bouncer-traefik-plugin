[Documentation](../README.md) › [How-to](README.md) › Observe before enforcing

# Observe before enforcing

A router in observe mode runs every check on real traffic and stops no request. The verdict header says what each request would have got. Turn it on first, look at the access log, and then let one check after another enforce.

> [!WARNING]
> **Observing AppSec or ModSec does not stop CrowdSec from banning visitors.** AppSec raises its alerts as usual, and so does ModSec when CrowdSec [reads its log](../modsecurity.md). A CrowdSec scenario can turn those alerts into a ban. Every router and every other bouncer that enforces LAPI decisions then blocks the visitor, for a request this router let through. To avoid it during a trial, observe LAPI too on every router that uses the same CrowdSec, and do not connect the log of the ModSec sidecar to CrowdSec until CRS is tuned.

## 1. Observe everything

```yaml
bouncerObserveOnly: true
bouncerRemediationHeadersCustomName: cs-remediation
```

Keep the header in the access log as in [See the verdict in access logs](verdict-in-access-logs.md). It is the only place where observed verdicts are reported: the plugin logs no line per request and does not count them as dropped in the CrowdSec metrics.

At startup the router logs WARN `crowdsec bouncer observe only`, with `observed` listing `rules` and the checks it uses. A router without that line enforces.

*Check:* [trigger a ban](test-ban-or-captcha.md) and request a page. Your application answers, and the header is `a=ban,r=lapi,o=cscli,l=block,rl=off,as=off,ms=off,m=observe` on a router that uses only LAPI.

## 2. Read the results

Requests that would have been stopped end with `m=observe`. `a` and `r` have the values they have when the verdict is enforced, so a dashboard or an alert built on them needs no change.

With the JSON access log:

```bash
# What would have been stopped, by action and reason
jq -r '."downstream_Cs-Remediation" // empty' access.log \
  | grep ',m=observe$' \
  | grep -oE '^a=[^,]+,r=[^,]+' \
  | sort | uniq -c | sort -rn
```

Look for requests of your own users, monitoring and integrations. Fix what would have blocked them before you enforce: a [CRS exclusion](../modsecurity.md#tune-crs), a higher [rate limit](../rate-limit.md), an [action rule](../rules.md), or a [trusted address](trusted-ips.md).

When several checks would have stopped a request, `a` and `r` are those of the first one. The others show `block`, `fail` or `backoff` in their own state. See [Verdicts that were only observed](verdict-in-access-logs.md#verdicts-that-were-only-observed).

## 3. Enforce one check at a time

Replace `bouncerObserveOnly` with the settings of the checks that still observe. Here LAPI and the action rules enforce, and the other three observe:

```yaml
bouncerRateLimitObserveOnly: true
bouncerAppsecObserveOnly: true
bouncerModsecObserveOnly: true
```

The `ban` and `captcha` rules of `bouncerActionRules` observe only with `bouncerObserveOnly`, so they enforce from this step on.

Remove one setting at a time, and read the log again after each. [`bouncerLapiObserveOnly`](../configuration.md#bouncerlapiobserveonly) does the same for LAPI.

## What observe mode still answers

- **HTTP 400 for a body that misses its deadline.** AppSec and ModSec wait for a body without `Content-Length` until `appsecBodyReadTimeout` or `modsecBodyReadTimeout`. A gRPC stream or a long upload gets HTTP 400 in observe mode too: exclude its route with a bypass rule first, as in [Run streaming request bodies through the WAF legs](streaming-request-bodies.md).
- **HTTP 400 or 499 for a body that could not be read, or a client that left.**
- **HTTP 302 for a captcha form.** A visitor who got the captcha page just before the router started to observe is sent back to the same page (`a=captcha,r=unchecked`), so the form does not reach your application.
- **HTTP 404 under `/crowdsec-internal/challenge/`** when AppSec does not answer the request itself. Its own answers on that prefix, the scripts of the bot challenge, are still served.

## Cost

The checks run as when they enforce: the same calls to LAPI, AppSec, ModSec and Redis, and the same wait before the request reaches your application. A visitor who would have been stopped by the first check goes through the others too, which then get more requests than when everything enforces.
