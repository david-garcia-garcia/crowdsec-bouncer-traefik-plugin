# Observe mode

## Language

**Observed verdict**:
The ban, captcha, challenge, rate-limit answer, 413, or 502 that a step would have written and did not, because `bouncerObserveOnly` or the setting of its leg (`bouncerLapiObserveOnly`, `bouncerRateLimitObserveOnly`, `bouncerAppsecObserveOnly`, `bouncerModsecObserveOnly`) is on. The first one of a request is reported in the remediation header with the members it has when enforced plus `m=observe`. Per router, and no part of a Client identity.
_Avoid_: `would-ban` or any second vocabulary, a log line per observed verdict, a drop count, a dry-run Client

## Overview

A router in observe mode runs its checks on real traffic, reports what it would have answered in the remediation header, and lets the request go on. The mode is resolved per router in `New` and read per step in `ServeHTTP`.

## How to use

- Resolve the five settings in `newObservedSteps` only. `New` stores the result in `Bouncer.observed`. A leg the router does not use never observes. The global setting covers every leg and the `ban` and `captcha` action rules. Keep the settings out of every ownership key and Client: two routers on one Client may differ.
- Call `states.startStep(observes)` before the action rules and before each leg. A `captcha` rule runs in the AppSec step and switches to the global mode with its own `startStep`.
- In every writer of a verdict, ask `states.observe(kind, reason, origin)` before any side effect (drop count, header, status, cookie, template, siteverify). When it is true, return false (not written), so the caller goes on as for a passthrough. A new writer returns a bool for this.
- Guard a side effect ahead of the writer with `states.observes()`: `Retry-After`, the quota headers, and `warnCaptchaSuperseded`.
- Close an observed ModSec block with `Client.DiscardBlock`, so the sidecar connection is reused.
- Keep these answers in every mode: the client-body 400 and 499, the 404 of an unanswered challenge callback, and AppSec's own `challenge` answers under that prefix.
- Run `redirectLeftoverCaptchaForm` before `enableFullDuplexForUnreadClientBody`. It answers a marker POST nobody validated with a 302 and `a=captcha,r=unchecked`.
- Add a row to `zzz_observe_only_test.go` for every new answer. It runs each one enforcing and observing and compares them.

## Pattern snippet

```go
if states.observe(headerKindBan, headerReasonModsec, "") {
	client.DiscardBlock(blocked)
	return false // not written: ServeHTTP goes on
}
b.recordDropped(req, originModsec, "ban")
b.setRemediationHeader(rw, states, headerKindBan, headerReasonModsec, "")
modsecurity.WriteBlock(rw, blocked)
return true
```

## Key files

- `pkg/bouncer/observe_only.go`
- `pkg/bouncer/remediation_header.go`
- `pkg/bouncer/bouncer_serve_captcha.go`
- `pkg/bouncer/zzz_observe_only_test.go`

## Gotchas

- The header is the only per-request record. No log line and no drop count per observed verdict. `warnObserveOnly` logs one startup WARN, `crowdsec bouncer observe only`, and adds a note when the header name is empty.
- A later step that enforces replaces the kept verdict, and its value has no `m`.
