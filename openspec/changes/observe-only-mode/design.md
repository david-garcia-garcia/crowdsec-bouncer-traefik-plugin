# Design

## Context

See `proposal.md` for the why and `specs/` for the behavior. Each verdict is written by one of four functions in `pkg/bouncer`: `handleBanStatusServeHTTP` (ban page), `handleCaptchaKindServeHTTP` (captcha gate), `handleAppsecResponseServeHTTP` (AppSec relay) and the ModSec block or 413 in `serveModSec`. They have 21 callers in production code. Every leg already returns a boolean: answered, or continue.

Constraints: the code runs under Yaegi v1 and v2; no goroutine on the body path; nothing about the header is computed without a header name.

## Goals / Non-Goals

**Goals:** one place decides whether a verdict is applied; the enforcing path keeps its behavior; the header is written in one call.

**Non-Goals:** observe per bucket or per action rule; a list setting; any change to `bouncerEnabled: false`, to shared instances, or to `pkg/wafhop`.

## Decisions

### 1. The writers ask, the legs do not
`ServeHTTP` sets the mode of each step before it runs: rules use the global setting; each leg uses global or its own; the `captcha` rule, which is served inside the AppSec step, uses the global setting alone. Each writer reads the mode **before any side effect** (drop counter, header, cookie, template, siteverify). When the step observes, the writer keeps the verdict if it is the first of the request and returns "not written".

`handleBanStatusServeHTTP` gains a boolean result, and its callers return it instead of a fixed `true`.

Alternative: a check at each of the 21 callers. Rejected, because a caller added later and forgotten would block in observe mode. Alternative: a response writer that discards. Rejected, because metrics, cookies and siteverify calls happen outside it.

Three side effects sit before a writer and need their own check: `Retry-After` in `answerRateLimit`, the `X-RateLimit-*` headers of `rateLimitQuotaHeaders` (a router that observes the rate limit sends none: they would announce a limit that nobody is held to), and WARN `warnCaptchaSuperseded`.

### 2. One per-request record
Today's `legStates` holds the states. It also gets the mode of the running step and the first observed verdict (`a`, `r`, `o` or `b`). It exists when there is a header name or the router observes something; otherwise it is a nil pointer. With observe mode and no header name it holds the mode, and nothing about the header is formatted.

The booleans of the five settings are resolved once in `New` and live on `Bouncer`, never on a shared client.

### 3. Header value
Order: `a`, `r`, `o` or `b`, `rules`, leg states, `m=observe`. The two writers of a value are the real answer (never `m`) and the one right before `next`: the first observed verdict with `m=observe`, or `a=pass`. `a=error,r=unfinished` at entry stays.

The branch for "states off" goes from every exit. The setting `BouncerRemediationHeadersLegStates` is deleted from `Config`.

Cost of the states, compiled, existing benchmark with four in-process legs: about 3.0 to 3.5 us per request and 55 to 64 allocations. Accepted.

### 4. ModSec block and 413
An observed block drains and closes the sidecar response through one exported function of `pkg/modsecurity`, so the connection returns to the pool. An observed 413 returns "not written": `bufferBody` has already put the prefix and the unread rest back on the request. Full duplex is turned on before `next`, which HTTP/1.1 needs here. Memory is at most the limit plus one byte, held until the application has read it.

### 5. Unreadable client address
In global mode `ServeHTTP` skips the trusted check, rules, legs and metrics, writes the header, and goes to the same `next` path as other requests. `ip.GetRemoteIP` stays the only owner of the address; nothing reads `RemoteAddr` instead.

### 6. Captchas
An observed captcha runs the gate up to its first write: widget asset, then `Check`, then the verdict. So solved visitors pass and the captcha Redis is read only when a captcha is due.

An observed leg never hands a captcha form to the gate. Right before `next`, a router that observes something, has a usable captcha, and matched no `bypassCaptcha` rule looks for the form marker when `ContentLength > 0`, with the detector that restores the body, and answers the same-path 302. It is at the end so that an enforcing leg sees the form first. An earlier redirect would loop: the enforcing leg would serve the page again and the form would never be validated.

The value is `r=unchecked`, not `r=solved`, because nothing was validated.

### 7. AppSec
`Policy.FailureAction` passes the router's own action, as today: `Query` only maps it to a result. Under `/crowdsec-internal/challenge/` the relay of action `challenge` ignores observe mode, because those are CrowdSec's own scripts and its submit endpoint; the existing 404 covers the rest.

### 8. Bucket action `log`
`ActionLog`, `ExceededBucket`, `Verdict.Exceeded`, the INFO line and their tests are deleted. Nothing else uses them.

## Risks / Trade-offs

- [An observing router is forgotten and protects nothing] → the startup WARN, and a note in the docs.
- [An observed AppSec or ModSec still causes bans: CrowdSec receives their events, and LAPI enforces the ban] → a visible note in the docs, on the setting and in the how-to.
- [A consumer compares whole header values, or reads a missing header as "passed"] → breaking change, migration note.
- [Visitors see which protections exist] → migration note with the `traefik-swapheaders` how-to.
- [A writer side effect left before the mode check] → one table test, per writer and per mode, that asserts no metric, cookie, status, body or `Retry-After`.
- [A router that observes still answers 400 to a stream without length that outlives the read deadline] → documented, with the bypass rule as the remedy.

## Migration Plan

One release with both removals. Rollback is the previous version; no stored data changes.

## Open Questions

None that change what is built. The assumed choices are in the run's `explore.md`.
