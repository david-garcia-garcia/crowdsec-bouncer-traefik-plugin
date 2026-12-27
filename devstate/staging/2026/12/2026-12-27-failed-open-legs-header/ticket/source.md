# Report the checks that failed open in the verdict header

## Problem
When a leg (LAPI, rate limit, AppSec, ModSec) gives no verdict and its failure or backoff action is `passthrough`,
the request continues and `bouncerRemediationHeadersCustomName` is not written. In the access log that request looks
the same as one every check inspected and allowed. A header with a single reason is not enough: several legs can fail
on the same request, and each later write replaces the earlier one (`setRemediationHeader` uses `Set`). A block has
the same gap: a ModSec ban does not tell that AppSec was down for that request.

## Requested behavior
With the feature on, and `bouncerRemediationHeadersCustomName` set, the header names EVERY leg that gave no verdict and
let the request continue. One key per leg, accumulated over the request, in the existing Structured Fields dictionary
syntax with no spaces:

| Situation | Header |
| --- | --- |
| All legs healthy, request allowed | none |
| ModSec down | `a=pass,modsec=failure` |
| AppSec backing off, ModSec down | `a=pass,appsec=backoff,modsec=failure` |
| Rate-limit Redis down too | `a=pass,ratelimit=failure,appsec=backoff,modsec=failure` |
| AppSec down, ModSec blocks | `a=ban,r=modsec,appsec=failure` |
| LAPI failed open (live/none) | `a=pass,lapi=failure` or `a=pass,lapi=backoff` |

- `a` and `r` keep their meaning: what was done, and which check decided. `a=pass` has no `r`: no check decided.
- The per-leg keys are also appended to ban, captcha and error values, and to relayed AppSec answers.
- A leg after the one that answered did not run: a missing key means "no failure recorded", not "healthy".
- Opt-in through its own setting, off by default. Off: every response is byte-for-byte what it is today.
  Reason: the header reaches the visitor and would reveal which protections are down.
- All four legs.

## To settle in explore (measure, do not assume)
- Setting name, following the existing `bouncerRemediationHeaders*` family; behavior when on with no header name set.
- LAPI passthrough outside live/none: unhealthy stream, and Redis cache failure (`bouncerLapiRedisFailureAction`).
  Which value they use.
- A leg with no published connection (misspelled or not-yet-loaded instance name) whose action is passthrough.
- AppSec passthrough is decided inside `appsec.Client.Query`, which returns a plain allow: the bouncer cannot tell it
  from a real allow today. Find the smallest change that makes it visible.
- Failure action `captcha` that lets the request continue (cleared gate, `bypassCaptcha` rule): is it a fail-open to report?
- Skips by an action rule or a trusted client are operator choices, not failures: not reported.
- Header written before `next.ServeHTTP`: the backend sending the same header name, a chain of two bouncer
  middlewares, and `modsecurity.WriteBlock`, which deletes headers the sidecar also sends.
- Whether a `headers` middleware in front can strip it for visitors while the access log keeps it. Do not claim
  either way in the docs without evidence.
- A cache or CDN in front may store the header with a passed response.

## Constraints
- Runs under Yaegi. No new state shared between requests; no allocation when the feature is off.
- No change to failure/backoff actions, gates, metrics or existing header values.
- Docs to update: `docs/configuration.md`, `docs/how-to/verdict-in-access-logs.md` (it says `r` is always present),
  `docs/failure-modes.md` (it says a passthrough carries no header), `docs/modsecurity.md`, plus `.traefik.yml` or
  examples only if sibling settings are listed there.
- No upstream PR or issue: the ask comes from the fork's owner.
