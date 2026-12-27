# Requirement
IssueKey: 2026-12-27-failed-open-legs-header

The caller spec follows in full, headings demoted one level. The grounded sections come after it.

## Report the state of every check in the verdict header

### Problem
When a leg (LAPI, rate limit, AppSec, ModSec) gives no verdict and its failure or backoff action is `passthrough`,
the request continues and `bouncerRemediationHeadersCustomName` is not written. In the access log that request looks
the same as one every check inspected and allowed. A header with a single reason is not enough: several legs can fail
on the same request, and each later write replaces the earlier one (`setRemediationHeader` uses `Set`). A block has
the same gap: a ModSec ban does not tell that AppSec was down for that request.

### Requested behavior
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

### To settle in explore (measure, do not assume)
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

### Constraints
- Runs under Yaegi. No new state shared between requests; no allocation when the feature is off; measure the cost per allowed request when on.
- No change to failure/backoff actions, gates, metrics or existing header values.
- Docs to update: `docs/configuration.md`, `docs/how-to/verdict-in-access-logs.md` (it says `r` is always present),
  `docs/failure-modes.md` (it says a passthrough carries no header), `docs/modsecurity.md`, plus `.traefik.yml` or
  examples only if sibling settings are listed there.
- No upstream PR or issue: the ask comes from the fork's owner.

## Current (code)
Paths are in the tree at `84c47ec3` (`origin/master`).

- A setting that reports the state of every check: not found. A per-leg state (`ok`, `blocked`, `failure`, `backoff`, `bypass`) kept during a request: not found. The only `bouncerRemediationHeaders*` setting is `BouncerRemediationHeadersCustomName` (`pkg/configuration/configuration.go`, line 159; default empty, line 444).
- Header writer: `pkg/bouncer/remediation_header.go` `setRemediationHeader` uses `Header().Set` and does nothing when no header name is configured. `formatRemediationHeader` returns empty when the kind or the reason is empty, so a value without `r` cannot be built today.
- Values written without `setRemediationHeader`: `handleAppsecResponseServeHTTP` (`pkg/bouncer/bouncer_serve_appsec_verdict.go`, relayed AppSec answers), and `pkg/captcha/captcha.go` `writeRemediationHeader` (the challenge page value comes from the bouncer; `a=captcha,r=solved` is a constant of that package).
- Leg order: `pkg/bouncer/bouncer.go` `ServeHTTP` runs LAPI, rate limit, AppSec, ModSec, then `next`. Each leg returns a boolean: `false` means "nothing written", for an allow and for a passthrough alike.
- LAPI passthrough: `pkg/bouncer/bouncer_serve_lapi.go` `applyFailureAction` returns `false`. Its callers are a missing client (`lapi-failure`), a live/none lookup error (`lapi-failure`), an unhealthy stream miss (`stream-unhealthy`) and a failed Redis cache read (`cache-fail`, with `b.lapiRedisFailureAction`). The live/none gate skip goes through `applyBackOffAction` (`lapi-backoff`).
- Rate-limit passthrough: `pkg/bouncer/bouncer_serve_ratelimit.go` `applyRateLimitAction` returns `false` for `ratelimit-failure` and `ratelimit-backoff`.
- AppSec backoff passthrough: `pkg/bouncer/bouncer_backoff_action.go` `applyBackOffAction` returns `false`; `answerAppsecQueryError` calls it on `appsec.ErrGateSkip`.
- AppSec failure passthrough: `pkg/appsec/query.go` `resultForFailureAction` returns `appsecAllow()` with a nil error, the same value `interpretAppsecBody` returns for a real 200 without an action.
- ModSec passthrough: `pkg/bouncer/bouncer_serve_modsec.go` `applyModsecFailureAction` returns `false`; the gate skip goes through `applyBackOffAction`.
- Whether the router uses a leg: `subscribed` on `legBinding` (`pkg/bouncer/leg_binding.go`), checked by the LAPI, AppSec and ModSec legs. `serveRateLimit` checks only the published client, so a router without the rate limit and a router whose owner is missing take the same path.
- Leg with no published connection: LAPI, AppSec and ModSec apply their failure action (`serveLAPI`, `applyAppsecServeHTTP`, `serveModSec`). The rate limit returns `false` before any action (`serveRateLimit`, line 41): its action belongs to the owner's policy, which is not there.
- Failure or backoff action `captcha` that lets the request continue: `false` from `captchaUnlessBypassed`, `captchaAppsecFailure`, `captchaModsecFailure` and `captchaRateLimitAction` for a `bypassCaptcha` rule, and from `handleCaptchaKindServeHTTP` (`pkg/bouncer/bouncer_serve_captcha.go`) for a widget asset or a cleared gate.
- Captcha action rule: `answerAppSec` (`pkg/bouncer/bouncer_serve_appsec.go`, line 44) applies the captcha rule instead of AppSec when `match.CaptchaName` is set; AppSec is not called.
- Ban action rule: `ServeHTTP` answers it before any leg runs.
- Skips by the operator: `match.SkipLapi`, `SkipRateLimit`, `SkipAppsec`, `SkipModsec`, and a trusted client, which `ServeHTTP` sends to `next` before any leg.
- ModSec block: `serveModSec` sets `a=ban,r=modsec` and then `pkg/modsecurity/inspect.go` `WriteBlock` deletes from the response every header name the sidecar sent and copies the sidecar's.
- Answers without the header today: HTTP 413 over `modsecBodyLimit` (`serveModSec`), HTTP 404 under `/crowdsec-internal/challenge/` (`serveAppSec`), HTTP 502 for an unreadable client address (`ServeHTTP`).
- `docs/how-to/verdict-in-access-logs.md`: `a` and `r` are "Always" present; "Requests that are let through get no header".
- `docs/failure-modes.md` line 234: "A `passthrough` carries no header". The table "The connection is not there" and the paragraph after it say that a misspelled WAF instance name gives no verdict header.
- `docs/modsecurity.md`: the sidecar answer table ends its no-verdict row with "or none", and line 420 says that an outage lets requests through "without a verdict header".
- `docs/configuration.md` `bouncerRemediationHeadersCustomName`: "Response header that tells why a request was blocked or challenged".
- `.traefik.yml` lists no sibling setting. `examples/modsecurity/dynamic.yml` lists `bouncerRemediationHeadersCustomName` on two middlewares.

## Affected
- `pkg/configuration/configuration.go`
- `pkg/bouncer/bouncer.go`, `remediation_header.go`, `bouncer_backoff_action.go`, `bouncer_serve_lapi.go`, `bouncer_serve_ratelimit.go`, `bouncer_serve_appsec.go`, `bouncer_serve_appsec_verdict.go`, `bouncer_serve_modsec.go`, `bouncer_serve_remediation.go`, `bouncer_serve_captcha.go`, `bouncer_serve_waf.go`
- `pkg/appsec/query.go`
- `docs/configuration.md`, `docs/how-to/verdict-in-access-logs.md`, `docs/failure-modes.md`, `docs/modsecurity.md`
- Specs that state today's behavior: `openspec/specs/core_plugin_middleware_bouncer/spec.md` (requirement "Structured remediation header values"), `openspec/specs/core_plugin_ratelimit_client/spec.md` (line 119, "No remediation header")

## Out of scope
- Any change to failure or backoff actions, gates, metrics, or existing header values (caller constraint).
- Any value for a leg that did not run because an earlier check answered: its key is missing (caller).
- New log lines or metrics for the state of a leg.
- An upstream PR or issue (caller).

## Unknowns
- The caller's list "To settle in explore" is open in full. In addition:
- Whether `a=captcha,r=solved` takes the per-leg keys: `pkg/captcha` writes it, not the bouncer.
- Whether the buffered sliding window, which counts locally on each replica while Redis is down, returns an error to the leg at all.
- Which value `appsec` takes when a captcha action rule answers or lets the request continue in place of AppSec.
- Which value `lapi` takes for a decision that `bouncerOriginBasedDecisionRemap` turns into a pass, for a captcha decision that a cleared gate or a `bypassCaptcha` rule lets through, and for a live/none lookup that returns a decision together with an error.
- Which value a WAF leg takes when the client body could not be read (`a=error`): the leg was needed and gave no verdict, but it did not fail.
- What the header says on the answers that carry none today: HTTP 413 over `modsecBodyLimit`, HTTP 404 under `/crowdsec-internal/challenge/`, HTTP 502 for an unreadable client address.
- Whether HTTP 401 from AppSec (a wrong key), which uses the failure action, is `appsec=failure`.
- Whether an oversized AppSec 200 response or a 200 with no readable action, both allowed today, is `ok` or `failure`, given that `ok` must mean a real verdict.
- Whether a WebSocket upgrade or a 1xx answer from the backend keeps a header set before `next`.

## Tensions
- **The live spec forbids this feature.** `openspec/specs/core_plugin_middleware_bouncer/spec.md` line 298 says that a failure-action or backoff-action passthrough MUST NOT set the header, that the plugin MUST NOT emit `allow: pass`, and that it MUST NOT add a public config key for this header. It also lists skip by action rule, trusted client, remap-to-pass, widget asset and a valid gate cookie as cases without the header. The ask adds `a=pass`, a setting, and the header on every response. The spec has to change; with the setting off, its present behavior stays.
- **"Every response" against answers without the header.** The ask puts the header on every response of the router. HTTP 413, 404 and 502 written by the plugin carry none today, and `a` has no value defined for them. A disabled bouncer (`bouncerEnabled: false`) calls `next` directly, and the spec does not name it.
- **Rate limit with no owner.** The router uses the leg, so its key should not be missing, but no failure action applies there and `serveRateLimit` does not tell it from a router without the rate limit.
- **`bypass` against "an earlier check answered first".** A ban action rule answers before any leg runs. The table gives `bypass` to a leg an action rule skipped and a missing key to a leg that did not run because something answered first.
- **One `failure` value against three LAPI reasons.** The caller's table has `failure` and `backoff`. For a failure, the LAPI leg distinguishes `lapi-failure`, `stream-unhealthy` and `cache-fail` in `r`; on a passed request there is no `r` to tell them apart.
- **Response headers deleted by the sidecar's block.** The ask puts the leg keys on a ModSec ban. `WriteBlock` removes the header when the sidecar sends the same name.
- **A header set before `next`.** A backend that sends the same name decides what the client and the access log see. Whether both values stay is not measured.
