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
