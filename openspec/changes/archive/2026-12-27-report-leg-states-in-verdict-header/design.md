# Design

## Context

See `proposal.md` for the motivation and `explore.md` of the run for the measurements. Constraints that shape the approach:

- The plugin runs under Yaegi (v1 is Traefik's default, v2 is where the verification runs).
- Each leg returns a boolean. `false` means "nothing written", for an allow and for a passthrough alike.
- 40 functions of `pkg/bouncer` take the `http.ResponseWriter`. The header is written by `setRemediationHeader`, by the AppSec relay, and by `pkg/captcha`.
- Some exits write no header at all today: `http.Error` for 502, `writeNoStoreError` for 404 and 413, and every path to `next`.

## Goals / Non-Goals

**Goals:** one place that builds the value; one note per leg, where the leg classifies its outcome; no response with an unfinished value; no change with the setting off.

**Non-Goals:** a header that survives a 1xx answer (needs a writer wrapper on every write); telling the three LAPI failures apart on a passed request (the Traefik log does).

## Decisions

### 1. The response header is the accumulator

With the feature on, `ServeHTTP` deletes the header right after the `enabled` check. Each leg appends `,<leg>=<state>`. The writer of the response reads what is there, puts `a=...,r=...` (and `o` or `b`) in front, and sets the result. With no writer, `ServeHTTP` sets `a=pass` plus the states before `next`.

The feature is on when the setting is true **and** the header name is not empty. `New` resolves that into one boolean on `Bouncer`; every new code path starts with it and builds no string when it is false.

Alternatives, measured or ruled out in `explore.md`: a struct pointer through the legs (0.7 us cheaper, one more parameter on most of the 40 functions), state on `clientrequest.Request`, a context value, a `ResponseWriter` wrapper, a sentinel error for the AppSec passthrough.

### 2. One join, in `remediation_header.go`

| Function (job) | Used by |
| --- | --- |
| note a leg state | the four legs, once per request each |
| join a formatted value with the noted states | `setRemediationHeader`, the relay, the two captcha values |
| set `a=pass` with the noted states | both `next` calls of `ServeHTTP` |

`formatRemediationHeader` and `formatAppsecRelayHeader` keep their results. An empty formatted value with the feature off writes nothing, as today. With the feature on, no value is the states alone: the only production case with an empty formatted value is a relayed AppSec action with no usable character, and the relay gives it `a=unknown,r=appsec` before the join. Every value therefore starts with `a=`.

A router answers a request once, so the join runs once. It is not written to be repeated.

### 3. Every exit of `ServeHTTP`

This table is the checklist for the exit test (task 4.1). "Writer" is who completes the value.

| Exit | Writer | Value |
| --- | --- | --- |
| Bouncer disabled | none | untouched |
| Client address unreadable, `http.Error` 502 | new call before `http.Error` | `a=error,r=client-address` |
| Trusted client, `next` | `ServeHTTP` | `a=pass`, `bypass` for each used leg |
| Ban action rule | `setRemediationHeader` | `a=ban,r=rules` |
| Ban page of any leg, HEAD, no template, a status without a body | `setRemediationHeader` | reason, then states |
| Captcha downgrade | `setRemediationHeader` | `a=ban,r=captcha-downgrade`, then states |
| Challenge page | `pkg/captcha`, value joined by the bouncer | `a=captcha,r=...`, then states |
| First solve 302, second-tab 302 | `pkg/captcha`, value joined by the bouncer | `a=captcha,r=solved`, then states |
| Rate-limit answer | `setRemediationHeader` | `a=ban,r=ratelimit,b=...`, then states |
| AppSec relay | the relay | states read before `user_headers` are copied; value set after |
| Client gone 499, server read timeout 499 or 400, body read 400, body deadline 400 | `setRemediationHeader` | `a=error,r=...`, states of the earlier legs |
| Unanswered challenge path, `writeNoStoreError` 404 | new call before it | `a=error,r=challenge-unanswered`, then states |
| Body over `modsecBodyLimit`, `writeNoStoreError` 413 | new call before it | `a=error,r=body-too-large`, then states |
| ModSec block | `setRemediationHeader`, then `WriteBlock` | the sidecar's value when it sends the same name |
| `next`: allowed, widget asset, cleared gate, `bypassCaptcha`, any passthrough | `ServeHTTP` | `a=pass`, then states |

The last statement of `serveLAPI` returns true without writing, for a LAPI mode that is none of the four. `ValidateParams` rejects such a mode, so no request reaches it.

The three new reasons are written only with the feature on. They need their own guard, because `setRemediationHeader` writes with the feature off too.

### 4. Where each leg notes its state

- A skipped leg notes `bypass` when it is subscribed, before the check for a missing connection.
- LAPI: a miss in `stream` or `alone` needs "a stream load has finished". `decisionstore.Store.StreamReady` holds it; `lapi.Client` gets a read accessor, called only with the feature on. A miss before the first load notes `failure` and still passes.
- Rate limit: a nil client is `failure` only when the router is subscribed. The leg must tell that apart from a router without the rate limit.
- AppSec: `appsec.Response` gets one boolean, tagged `json:"-"` so CrowdSec's JSON cannot set it, true only when `resultForFailureAction` answers `passthrough`. `Query` keeps its signature and its allow. `appsecAllow` returns a new value on each call, so nothing is shared.
- AppSec client-body errors note nothing. ModSec does the same, 413 included.
- A state is noted before the action is applied, so the action cannot change it.

### 5. Captcha takes the solved value from its caller

`captcha.Client.ServeHTTP` and `WriteSolvedRedirect` take the formatted solved value next to the challenge value. The constant moves to the bouncer, which already owns the closed table. This is the one change existing tests need: 32 calls of the first and 2 of the second.

### 6. The setting

`BouncerRemediationHeadersLegStates bool` with JSON name `bouncerRemediationHeadersLegStates`, default false. It is per router, like the header name, and is not part of any connection's ownership key. On without a header name it does nothing, with no startup error and no log line.

### 7. The header stays on the response

Traefik's access log keeps a reference to the request headers and reads them when the request ends. The bouncer could therefore write the value to the request after `next.ServeHTTP` returns: logged, not sent to the visitor, not sent to the backend. Rejected, on measurements: with a `mirroring` service Traefik still copies the request headers for the mirrors at that moment, and the process ends with `concurrent map iteration and map write`. Behind `retry` or `buffering`, which copy the request, the value is not logged.

Hiding the header is left to an outermost middleware that moves it from the response to the request while the response is written, which is before a default `mirroring` service copies the request for its mirrors (with `streamBody` the copies exist before the main request starts; read in the source, not measured). Measured with `traefik-swapheaders` v1.0.0-beta.1 and this plugin on Traefik v3.8.3, Yaegi v1 and v2: see `explore.md` of the run.

## Risks / Trade-offs

- [A new exit added later forgets to complete the value] → the exit test checks every response with one helper, on the headers as they were sent (`ResponseRecorder.Result()`, or the `next` handler's view), not on the live map.
- [A panic inside a leg: Traefik's own 500 could carry the unfinished value] → accepted and not covered by the requirement. The plugin does not write that response, and a recover on every request is not worth it.
- [The header tells the visitor which protections exist and which are down] → off by default, and the docs say it next to the setting.
- [Traefik's `headers` middleware removes it from the access log too; a 103 loses it; the backend's same-name header is added] → measured, documented, no code. The docs give a setup that keeps it in the log and hides it from visitors: `traefik-swapheaders` as the outermost middleware (decision 7).
- [A cache or CDN stores the states of the request that filled it] → documented as not tested.
- [About 1.2 us per request on Yaegi v2 when on] → opt-in; a Go benchmark with the setting on and off is part of the tasks.
- [The CI e2e runs Yaegi v1] → the affected Pester file also runs locally on Yaegi v2 from a scratch copy of the compose file.

## Migration Plan

Nothing to migrate: the setting is off by default. Rollback is removing the setting, or going back to the earlier plugin version, which ignores it.
