# Report the state of every check in the verdict header

## Problem
When a leg (LAPI, rate limit, AppSec, ModSec) gives no verdict and its failure or backoff action is `passthrough`,
the request continues and `bouncerRemediationHeadersCustomName` is not written. In the access log that request looks
the same as one every check inspected and allowed. A header with a single reason is not enough: several legs can fail
on the same request, and each later write replaces the earlier one (`setRemediationHeader` uses `Set`). A block has
the same gap: a ModSec ban does not tell that AppSec was down for that request.

## Requested behavior
With the feature on, and `bouncerRemediationHeadersCustomName` set, EVERY response of the router carries the header, with
the state of each leg the router uses. One key per leg (`lapi`, `ratelimit`, `appsec`, `modsec`), accumulated over the
request, in the existing Structured Fields dictionary syntax with no spaces.

| Leg value | Meaning |
| --- | --- |
| `ok` | The leg gave a verdict and it was to allow. |
| `blocked` | The leg gave a verdict and it was to block or challenge (`a` tells ban from captcha). |
| `failure` | The leg was needed and gave no verdict. Same word as the existing `r=<leg>-failure`; `error` is avoided because `a=error` already means a client body error. |
| `backoff` | The backoff gate skipped the leg. |
| `bypass` | An action rule or a trusted client skipped the leg. |
| (key missing) | The router does not use the leg, or an earlier check answered first and the leg did not run. |

| Situation | Header |
| --- | --- |
| All healthy, allowed | `a=pass,lapi=ok,ratelimit=ok,appsec=ok,modsec=ok` |
| AppSec backing off, ModSec down, both passthrough | `a=pass,lapi=ok,ratelimit=ok,appsec=backoff,modsec=failure` |
| AppSec down (passthrough), ModSec blocks | `a=ban,r=modsec,lapi=ok,ratelimit=ok,appsec=failure,modsec=blocked` |
| ModSec down, failure action ban | `a=ban,r=modsec-failure,lapi=ok,ratelimit=ok,appsec=ok,modsec=failure` |
| Rule skips AppSec | `a=pass,lapi=ok,ratelimit=ok,appsec=bypass,modsec=ok` |
| LAPI bans | `a=ban,r=lapi,o=CAPI,lapi=blocked` |

- The leg value is the state of the leg, not the action taken: a failure answered with a ban is `failure`, not `blocked`.
- `a` and `r` keep their meaning: what was done, and which check decided. `a=pass` has no `r`: no check decided.
- The leg keys are also appended to ban, captcha and error values, and to relayed AppSec answers.
- Opt-in through its own setting, off by default. Off: every response is byte-for-byte what it is today.
  Reason: the header reaches the visitor and would reveal which protections exist and which are down.
- All four legs.

## To settle in explore (measure, do not assume)
- Setting name, following the existing `bouncerRemediationHeaders*` family; behavior when on with no header name set.
- LAPI passthrough outside live/none: unhealthy stream, and Redis cache failure (`bouncerLapiRedisFailureAction`).
  Which value they use.
- A leg with no published connection (misspelled or not-yet-loaded instance name) whose action is passthrough.
- AppSec passthrough is decided inside `appsec.Client.Query`, which returns a plain allow: the bouncer cannot tell it
  from a real allow today. Find the smallest change that makes it visible.
- Failure action `captcha` that lets the request continue (cleared gate, `bypassCaptcha` rule): is it a fail-open to report?
- `bypass` for each way a leg is skipped: action rules, trusted clients, and rules that ban before any leg runs.
- `ok` must mean a real verdict. For LAPI in stream mode, what `ok` means when the stream is unhealthy or never loaded.
- Rate limit without a verdict of its own (challenge-form answers, owner unavailable, buffered window during a Redis
  outage, dry run over the limit): which value each gets.
- Header written before `next.ServeHTTP`: the backend sending the same header name, a chain of two bouncer
  middlewares, and `modsecurity.WriteBlock`, which deletes headers the sidecar also sends.
- Whether a `headers` middleware in front can strip it for visitors while the access log keeps it. Do not claim
  either way in the docs without evidence.
- A cache or CDN in front may store the header with a passed response.

## Constraints
- Runs under Yaegi. No new state shared between requests; no allocation when the feature is off; measure the cost per allowed request when on.
- No change to failure/backoff actions, gates, metrics or existing header values.
- Docs to update: `docs/configuration.md`, `docs/how-to/verdict-in-access-logs.md` (it says `r` is always present),
  `docs/failure-modes.md` (it says a passthrough carries no header), `docs/modsecurity.md`, plus `.traefik.yml` or
  examples only if sibling settings are listed there.
- No upstream PR or issue: the ask comes from the fork's owner.
