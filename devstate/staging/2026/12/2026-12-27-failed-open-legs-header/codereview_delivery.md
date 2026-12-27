# Delivery

## Motivation
A router can run four checks on a request: LAPI, the rate limit, AppSec and ModSec. When one of them cannot give a verdict, its failure action or its backoff action decides what happens. With `passthrough`, the request goes on to the application. The verdict header (`bouncerRemediationHeadersCustomName`) is what puts the plugin's answer in the access log.

That header is written only when the plugin blocks, challenges or answers an error. Take a router with `passthrough` on both WAF checks, AppSec backing off and ModSec down. The request passes with no WAF inspection and no header, so its access log line looks the same as the line of a request that all four checks inspected and allowed.

A block has the same gap. `a=ban,r=modsec` names the check that decided. It does not say that AppSec was down for that request.

Three answers of the plugin itself carry no header either: HTTP 413 for a body over `modsecBodyLimit`, HTTP 404 for an unanswered request under `/crowdsec-internal/challenge/`, and HTTP 502 for a client address that cannot be read.

If this is left alone, an operator can learn from the Traefik log that a backend was down, but cannot pick out of the access log the requests that passed uninspected during the outage.

Priority: P2 — real operator pain with limited blast radius: requests that passed uninspected cannot be told apart in the access log, while the Traefik log still reports the outage

## Implementation
With the setting on, the verdict header is on every response of the router and ends with one key per check the router uses:

- Every check allows the request: `a=pass,lapi=ok,ratelimit=ok,appsec=ok,modsec=ok`
- AppSec is backing off and ModSec is down, both with `passthrough`: `a=pass,lapi=ok,ratelimit=ok,appsec=backoff,modsec=failure`
- AppSec is down with `passthrough`, and ModSec blocks: `a=ban,r=modsec,lapi=ok,ratelimit=ok,appsec=failure,modsec=blocked`

`a` tells what the plugin did with the request; each check's key tells what happened to that check.

The response header itself collects the states. With the setting on and a header name set, `ServeHTTP` clears the header first. Each leg the router uses then appends `,<leg>=<state>` where it classifies its outcome, before it applies any action, so a failure answered with a ban is still `failure`. The states are `ok`, `blocked`, `failure`, `backoff` and `bypass`. A key is missing when the router does not use the leg, when an earlier check answered first, or when the client's body or connection failed before AppSec or ModSec had a verdict.

Whoever answers the request puts `a=...,r=...` in front of the collected states: the shared header writer, the relayed AppSec answer, or the captcha page and its solved redirect. When nobody answers, `ServeHTTP` sets `a=pass` plus the states before it calls the application. The 413, 404 and 502 answers get reasons of their own, only with the setting on.

Two outcomes were not visible to the bouncer and now are. An AppSec allow made by failure action `passthrough` is marked on the decision, in a field that CrowdSec's JSON cannot set. The LAPI client tells whether a stream load has finished, so a miss before the first load is `failure` and not `ok`.

Failure and backoff actions do not change. With the setting off, the new code writes nothing. In a probe on Traefik v3.8.3 with Yaegi v2, the bookkeeping for four legs took about 1.2 microseconds per request with the setting on and about 0.1 with it off; the probe did not measure the whole plugin.

Known limits, documented and not handled in code: visitors receive the header unless the operator hides it, a 103 Early Hints answer from the application loses the header on the final response, an application that sends the same header name adds a second value, and a ModSec block that carries the name replaces the plugin's value.

## What this changes
**Operators.** New opt-in setting `bouncerRemediationHeadersLegStates: true` (default `false`, needs `bouncerRemediationHeadersCustomName`) puts the state of each check in the verdict header, passed requests included, for example `a=pass,lapi=ok,ratelimit=ok,appsec=failure,modsec=ok`; the docs also give a [`traefik-swapheaders` setup](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-failed-open-legs-header/docs/how-to/verdict-in-access-logs.md#keep-the-header-in-the-log-and-hide-it-from-visitors) that keeps the header in the access log and hides it from visitors, except on a WebSocket 101.

**Admin users.** None.

**Developers.** `captcha.Client.ServeHTTP` and `WriteSolvedRedirect` now take the formatted solved value from the caller, `appsec.Response` has a new `FailurePassthrough` field, and `lapi.Client` has a new `StreamLoaded` accessor.

**End users.** Only where an operator turns the setting on: responses show visitors which checks the router uses and which are down, unless the operator hides the header.
