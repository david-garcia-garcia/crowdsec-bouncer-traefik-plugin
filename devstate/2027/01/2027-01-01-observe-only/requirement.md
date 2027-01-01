# Observe-only mode for the bouncer: one global setting and one per leg

Origin: owner request in chat, 2027-01-01. No upstream PR or issue.

## Problem
An operator cannot try the plugin, or one of its checks, on production traffic without the risk of blocking legitimate visitors. Commercial WAFs offer this (AWS WAF `Count` action). Today only a rate-limit bucket can do something similar (`action: log`), and it reports to the log, not to the verdict header.

## Desired
Five new boolean settings, all per router (read by the middleware that has `bouncerEnabled`), all default `false`, so an existing configuration behaves exactly as before:

- `bouncerObserveOnly`: global. This router evaluates everything and blocks nothing.
- `bouncerLapiObserveOnly`, `bouncerRateLimitObserveOnly`, `bouncerAppsecObserveOnly`, `bouncerModsecObserveOnly`: the same for one leg; the other legs keep enforcing.

Rules agreed with the owner:
1. The global setting wins: when it is true every leg observes, whatever its own setting says.
2. An observed leg still calls its backend as usual (same cost and latency). When it would have answered (ban, captcha, challenge, rate-limit answer), that is recorded and the request continues to the NEXT leg, which runs normally.
3. When an observed leg's backend fails or backs off, the request is not blocked either: its FailureAction and BackOffAction (and bouncerLapiRedisFailureAction for LAPI) do not answer.
4. The global setting also covers what is not a leg: `ban` and `captcha` rows of `bouncerActionRules` are recorded and not applied. `bypass*` actions keep working in every mode. Per-leg settings do not affect `bouncerActionRules`.
5. Errors the plugin itself answers do not cut the request where it can safely continue: in global mode the 502 for an unreadable client IP, and the 413 of ModSec (`modsecBodyLimit`) in global mode or with ModSec observed, let the request through (the leg did not inspect it). The application must receive the same bytes, whole. The 400 for a body that did not arrive in time must be INVESTIGATED in explore (can the unread body still be forwarded whole after the read deadline?); if it cannot be forwarded intact, keep the 400 and document it. A client that already left keeps its 499.
6. The verdict header (`bouncerRemediationHeadersCustomName`) IS the place where the operator analyses traffic, and existing dashboards must work unchanged in observe mode. It is the only per-request record of an observed verdict: add NO per-request log line for it, at any level.
   - An observed verdict writes the SAME values enforcement would write (`a`, `r`, `o`, `b`), plus the member `m=observe` as the LAST member of the whole value: `a=ban,r=lapi,o=CAPI,l=block,rl=ok,as=ok,ms=ok,m=observe`. No `would-*` keys, no second header.
   - Several steps would have acted and all observe: `a/r/o/b` are those of the FIRST one, because enforcement would have ended there. The others show in the leg states.
   - One step observes and a later one really answers: the header is the real answer, WITHOUT `m`. `m=observe` therefore always means the plugin did not block this request.
   - A failure or backoff action that would have blocked is reported the same way: `a=ban,r=appsec-failure,...,m=observe`.
6b. REMOVE the setting `bouncerRemediationHeadersLegStates`. The leg states are ALWAYS part of the verdict header when `bouncerRemediationHeadersCustomName` is set, on every response, requests that pass included, exactly as with the setting on today. Without a header name nothing is written and nothing is computed. Remove the setting from code, docs, specs, examples and tests. Breaking (it shipped in v1.10.0 and the default was off): migration note in PR/commit only. Measure what Traefik does with a configuration that still sets the removed key and put the result in that note.
7. An observed verdict is NOT counted as a dropped request or dropped bytes in the CrowdSec usage metrics.
8. One WARN at startup per router when any of the five settings is on, naming what is observed, so nobody leaves it on unnoticed. When `bouncerRemediationHeadersCustomName` is empty the WARN also says that observed verdicts are not reported anywhere. The WARN is not written when `bouncerEnabled` is false.
9. Per-router: two routers that share one leg instance can differ, one enforcing and one observing.
10. REMOVE the rate-limit bucket `action: log`, with its INFO line `crowdsec bouncer rate limit exceeded` and the code, tests, docs, specs and examples that exist only for it. Logs are not where traffic is analysed. Valid bucket actions become `ratelimit` and `captcha`; `log` is rejected at startup like any other unknown value. This is a breaking change: mark the PR title and commit as breaking and put the migration note in the PR/commit only (not in docs). `bouncerRateLimitObserveOnly` is how a rate-limit policy is tried.

## Must be documented prominently
Observing AppSec or ModSec does not guarantee that nobody is banned: CrowdSec still receives their events and may create a ban, which LAPI enforces on this router unless LAPI is observed too, and on every other enforcing router that uses the same CrowdSec.

## Out of scope
- An `observe`/`log` action per `bouncerActionRules` row.
- A per-bucket observe action.
- A list setting such as `bouncerObserveLegs` (proposed and rejected by the owner).
- Changing `bouncerEnabled: false` (evaluates nothing).

## Points explore must settle
- AppSec challenge callbacks (`/crowdsec-internal/challenge/`) while AppSec is observed: no challenge page is served, and the prefix must still never reach the application.
- A captcha form POST or a captcha widget asset on an observing router (page opened before the switch).
- An AppSec-only side effect of `appsec.Policy.FailureAction`, which Query applies itself.
- A matching `captcha` action rule replaces AppSec captcha/challenge verdicts today: define what happens in each mode.
- Rate limit: whether later buckets are still counted after an observed bucket would have answered. Prefer the same counting as in enforcement, so counts are faithful.

## Owner decisions of 2027-01-01 after explore (they override explore.md)
- Header format: rules 6 and 6b above. The `would-*` format was rejected because dashboards that ingest the current flags would not work in simulation.
- Body that misses the read deadline: keep today's cut and HTTP 400 in every mode, without `m`. It is a connection problem, not a block. No goroutine on the body path; withdraw that deviation.
- Solved captchas are not reported as a would-be captcha. A leftover captcha form gets the same-path redirect, unvalidated, and never reaches the application.

---

# Grounding (prepare)
IssueKey: 2027-01-01-observe-only

Everything above this line is the caller spec, copied in full. The sections below ground it in the tree at dest `1684187e`. They add no product ask.

## Current (code)

- Observe settings: `not found`. No `*ObserveOnly` field exists on `Config` (`pkg/configuration/configuration.go:149-168` holds the `bouncer*` fields; defaults in `New`, `configuration.go:450`; validation in `ValidateParams`, `configuration.go:684`).
- Order of checks: action-rule `ban`, LAPI, rate limit, AppSec (with the `captcha` action rule), ModSec, next (`pkg/bouncer/bouncer.go:161-223`). Each `serve*` returns true when it wrote the response, and the request then stops.
- `bouncerEnabled: false` calls next at once (`pkg/bouncer/bouncer.go:162-165`), but `New` still runs and logs (`pkg/bouncer/bouncer.go:70-152`).
- Rule 10, bucket `action: log`, shipped in tag `v1.10.0`:
  - Code: `ActionLog` (`pkg/ratelimit/bucket_rule.go:24`), its validation and error text (`compileBucketAction`, `pkg/ratelimit/bucket_set.go:175-184`), `ExceededBucket` and `Verdict.Exceeded` (`pkg/ratelimit/charge.go:11-16`, `34`, `79-80`), and the INFO line (`pkg/bouncer/bouncer_serve_ratelimit.go:23-24`, `78-82`).
  - Tests: `pkg/ratelimit/zzz_bucket_set_test.go`, `pkg/ratelimit/zzz_charge_test.go`, `pkg/bouncer/zzz_rate_limit_test.go`, `pkg/bouncer/zzz_rate_limit_captcha_test.go`, `pkg/bouncer/zzz_leg_states_test.go`, `pkg/configuration/zzz_rate_limit_test.go`, and the `dry-run` bucket in `tests/e2e/real/config/dynamic/rate-limit.yml:100-103`.
  - Docs and specs: `docs/rate-limit.md` (lines 66, 199, 308), `docs/configuration.md:909`, `knowledge/devdocs/core_plugin_ratelimit.md`, `openspec/specs/core_plugin_ratelimit_buckets/spec.md`.
- Rule 2, answers of each leg:
  - LAPI: `pkg/bouncer/bouncer_serve_lapi.go:19` (`serveLAPI`), through `remediateUnderActionRules` (`pkg/bouncer/bouncer_serve_captcha.go:140`).
  - Rate limit: `pkg/bouncer/bouncer_serve_ratelimit.go:43` (`serveRateLimit`).
  - AppSec: `pkg/bouncer/bouncer_serve_appsec_verdict.go:18` (`answerAppsecVerdict`).
  - ModSec: `pkg/bouncer/bouncer_serve_modsec.go:24` (`serveModSec`).
- Rule 3, failure and backoff:
  - LAPI failure, and the Redis cache read: `applyFailureAction` (`pkg/bouncer/bouncer_serve_lapi.go:125`), called at lines 41 and 120.
  - Backoff of LAPI, AppSec and ModSec: `applyBackOffAction` (`pkg/bouncer/bouncer_backoff_action.go:19`).
  - AppSec failure: `applyAppsecFailureAction` with no client (`pkg/bouncer/bouncer_serve_appsec.go:79`); otherwise `Query` applies the action (`pkg/appsec/query.go:91`).
  - ModSec failure: `applyModsecFailureAction` (`pkg/bouncer/bouncer_serve_modsec.go:75`).
  - Rate limit, both: `applyRateLimitAction` (`pkg/bouncer/bouncer_serve_ratelimit.go:165`). The actions come from the policy of the rate-limit owner, not from the router.
- Rule 4, action rules: `ban` answers before every leg (`pkg/bouncer/bouncer.go:202-206`). `captcha` is served inside the AppSec step (`pkg/bouncer/bouncer_serve_captcha.go:38`), so a challenge there ends the request before ModSec. `bypass*` skips go through `legBinding.skips` (`pkg/bouncer/leg_binding.go:24`) and `bypassesCaptcha` (`pkg/bouncer/bouncer_serve_captcha.go:48`).
- Rule 5, the plugin's own answers:
  - 502 for an unreadable client IP: `pkg/bouncer/bouncer.go:175-181`, before the trusted-client check, the action rules and every leg.
  - 413 over `modsecBodyLimit`: `pkg/bouncer/bouncer_serve_modsec.go:51-55`. `bufferBody` has already put the buffered bytes plus the unread rest back on the request (`pkg/wafhop/body.go:148-157`).
  - 400 for a body that did not arrive in time: `handleBodyReadTimeoutServeHTTP` (`pkg/bouncer/bouncer_serve_waf.go:93`), for AppSec and ModSec. On that path `bufferBody` returns without putting the bytes it read back (`pkg/wafhop/body.go:144-146`), after `cutBodyRead` expired the read deadline or closed the body (`pkg/wafhop/body.go:165`).
  - 499 for a client that left: `handleClientDisconnectedServeHTTP` (`pkg/bouncer/bouncer_serve_waf.go:37`).
- Rule 6, verdict header: `formatRemediationHeader` and the leg states are in `pkg/bouncer/remediation_header.go`. The value carries one action, one reason, and an origin or a bucket (lines 89-116). `block` already means "gave a verdict: block or challenge, whatever the router then did" (line 72), with no action, reason, origin or bucket. A request that goes on to next gets a header only with leg states on (`setLegStatesPassHeader`, line 191).
- Rule 6, log lines: the legs write a TRACE line when they reach a verdict (`pkg/bouncer/bouncer_serve_lapi.go:46` and `81`, `pkg/bouncer/bouncer_serve_ratelimit.go:102` and `108`), as does an action-rule ban (`pkg/bouncer/bouncer.go:203`).
- Rule 6b, `bouncerRemediationHeadersLegStates`, shipped in tag `v1.10.0`, default off: the field and its default (`pkg/configuration/configuration.go:166`, `481`), the resolved boolean (`pkg/bouncer/bouncer.go:39`, `122`), and the two ways every exit sets the header, with and without it (`pkg/bouncer/remediation_header.go:129-210`). With it off, a request that passes, the 413, the 404 under the challenge prefix, and the 502 have no header. The call sites and the consumers are in `explore.md`.
- Rule 7, dropped metrics: `recordDropped` (`pkg/bouncer/bouncer_serve_remediation.go:78`) is called by the ban writer (line 37), the captcha gate (`pkg/bouncer/bouncer_serve_captcha.go:122`), the AppSec relay (`pkg/bouncer/bouncer_serve_appsec_verdict.go:81`) and the ModSec block (`pkg/bouncer/bouncer_serve_modsec.go:40`).
- Rule 8, startup WARN for observe mode: `not found`. Existing per-router startup WARNs are written from `New` (`warnStricterBackOffActions`, `pkg/bouncer/bouncer_backoff_action.go:35`).
- Rule 9, one leg shared by several routers: each router holds its own `legBinding` and actions on `Bouncer` (`pkg/bouncer/bouncer.go:101-133`).
- Prominent note that CrowdSec may still ban from AppSec or ModSec events: `not found` in the docs.
- Challenge callbacks: an unanswered path under `/crowdsec-internal/challenge/` gets 404 and never reaches the application (`pkg/bouncer/bouncer_serve_appsec.go:34-40`).
- Captcha form POST and widget assets: `handleCaptchaKindServeHTTP` (`pkg/bouncer/bouncer_serve_captcha.go:79`), `answerAppSec` (`pkg/bouncer/bouncer_serve_appsec.go:55-57`), and the rate-limit step (`pkg/bouncer/bouncer_serve_ratelimit.go:56-66`).
- A matching `captcha` rule replaces an AppSec captcha or challenge verdict: `pkg/bouncer/bouncer_serve_appsec_verdict.go:35-37` and `44-46`.
- Counting: a `ratelimit` bucket over its limit stops the walk, so later buckets are not counted (`pkg/ratelimit/charge.go:72-74`).

## Affected

- `pkg/configuration`: five settings.
- `pkg/bouncer`: the request path of every leg, the action rules, the verdict header, the startup WARN, and the INFO line that goes away.
- `pkg/ratelimit`: the `log` action and its verdict field go away.
- Docs, devdocs, specs and the e2e stack: the new settings, and every mention of the `log` action.
- Users of existing configurations: the five settings default to `false`. A configuration with a bucket `action: log` stops starting. A router with a header name and without the leg states gets longer values, and a header on the requests that pass, which visitors see too. A configuration that still sets `bouncerRemediationHeadersLegStates` starts, and the key is ignored.

## Out of scope (inferred, not taken)

- An observe setting on the leg owners (`rateLimit*`, `appsec*`, `modsec*`, `lapi*`).
- A new usage metric for observed verdicts.
- Any change to failure or backoff defaults, or to how the gates count.
- An alias or a deprecation period for `action: log`. The spec asks for a startup error.

## Unknowns

None open at prepare level. The owner answered the format, the leg states, the body read deadline and the captcha form on 2027-01-01; explore settles the rest.

## Tensions

- Rule 6 keeps existing dashboards working, and rule 6b changes what they receive: values gain the leg states, and passing requests gain a header. A consumer that compares the whole value, instead of reading it by key, breaks.
- "Blocks nothing" has two exceptions the owner accepts: a body that misses the read deadline keeps its 400, and a leftover captcha form gets a redirect.
- Rule 4 in global mode: the `captcha` rule lives inside the AppSec step and ends the request there. Recording it must still let ModSec run.
- Rule 3 speaks of the leg's own FailureAction and BackOffAction. For the rate limit both belong to the shared owner, so the router must ignore them without changing the owner.
- Faithful counts: the walk stops at the first `ratelimit` bucket over its limit, so later buckets are never tried on that request.
- Once `log` is removed there is no way to try one bucket while the others enforce; the spec accepts this.
