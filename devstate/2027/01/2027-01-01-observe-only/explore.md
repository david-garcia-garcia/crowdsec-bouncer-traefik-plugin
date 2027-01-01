# Explore

## Concepts

### Units

| Unit | Path | Job in this change |
| --- | --- | --- |
| `Config` | `pkg/configuration/configuration.go` | Five booleans, default `false`. `BouncerRemediationHeadersLegStates` goes away. |
| `Bouncer` | `pkg/bouncer/bouncer.go` | Holds which steps observe; sets the mode of each step in `ServeHTTP`; the 502; the last check before `next`. |
| `legStates` | `pkg/bouncer/remediation_header.go` | The per-request record every leg already receives. Gains the mode of the running step and the first observed verdict. Always on with a header name. |
| Ban writer | `handleBanStatusServeHTTP`, `bouncer_serve_remediation.go` | Every ban of every leg, rule, failure and backoff ends here. |
| Captcha gate | `handleCaptchaKindServeHTTP`, `bouncer_serve_captcha.go` | Every captcha ends here. |
| AppSec relay | `handleAppsecResponseServeHTTP`, `bouncer_serve_appsec_verdict.go` | Challenge pages and unknown actions. |
| ModSec block and 413 | `serveModSec`, `bouncer_serve_modsec.go` | The sidecar's page, and the plugin's own 413. |
| Bucket actions | `pkg/ratelimit` | `log` goes away. |

```
ServeHTTP
  client IP error ......... global: observed error, next   else 502
  rules: ban .............. mode = global
  LAPI .................... mode = global or LAPI
  rate limit .............. mode = global or rate limit
  AppSec .................. mode = global or AppSec
    captcha rule .......... mode = global
  ModSec .................. mode = global or ModSec
  captcha form left over .. 302 (only on a router that observes something)
  next

every answer -> ban writer | captcha gate | AppSec relay | ModSec block/413
                   mode observes: keep the first verdict, return "not written"
                   mode enforces: today's code
```

### Call sites

Roots searched: `pkg`, `*.go` at the module root, `tests/e2e`, `docs`, `docs-site`, `examples`, `openspec/specs`, `knowledge/devdocs`.

- Writers (`handleBanServeHTTP`, `handleBanStatusServeHTTP`, `handleCaptchaKindServeHTTP`, `handleAppsecResponseServeHTTP`, `handleRemediationServeHTTP`): 21 production calls, 11 in tests, all in `pkg/bouncer`.
- `modsecurity.Client.Inspect`: 1 production call, 10 in tests. Its signature does not change.
- `ActionLog`: 4 production lines, 9 in tests. `ExceededBucket` and `Verdict.Exceeded`: 4 and 6. Other files of rule 10 are listed in `requirement.md`, plus `openspec/specs/core_plugin_middleware_bouncer/spec.md:477`, `tests/e2e/real/rate_limit.Tests.ps1:21` and `105-111`, and `tests/e2e/real/config/dynamic/rate-limit.yml:6`, `21-25`, `89-106`.
- `BouncerRemediationHeadersLegStates`, production: 4 lines (`configuration.go:166`, `481`, `bouncer.go:39`, `122`) and `setLegStates*` or `newLegStates` at 7 calls. Tests: `pkg/configuration/zzz_leg_states_test.go` (the setting itself), the three-mode fixture (`zzz_leg_states_fixture_test.go:33-84`, `225-278`) and its users, the benchmark, and `zzz_servehttp_zoned_ipv6_paths_test.go:205`, `260`.
- Routers with a header name and no leg states today, whose values change: 48 lines in `tests/e2e/real`, 5 in `tests/e2e/mock`, minus the 4 that set it.
  - Passing requests asserted to have **no** header (13 assertions): `appsec.Tests.ps1:123`, `133`, `bypass_captcha.Tests.ps1:56`, `rate_limit.Tests.ps1:48`, `112`, `125`, `165`, `182`, `rate_limit_captcha.Tests.ps1:65`, `96`, `110`, `rate_limit_shared.Tests.ps1:188`, `212`. ModSec and backoff tests reach theirs through `Get-ResponseHeader`.
  - Exact values: about 65 lines in the real suite (`modsec`, `modsec_engines`, `waf_dual`, `waf_backoff`, `lapi_backoff`, `captcha`, `captcha_ip`, `simple-bouncer` and the files above), and 5 in the mock suite (`appsec/run.sh:104`, `109`, `appsec-captcha/run.sh:24`, `56`, `custom-ban-page/run.sh:27`), whose `assert_header` compares the whole value.
  - Unit tests with an exact `a=` value outside the leg-state files: 29 files, most in `pkg/bouncer`.
- Docs that name the setting or say a passing request has no header: `docs/configuration.md`, `docs/how-to/verdict-in-access-logs.md`, `docs/how-to/captcha-off-api-routes.md`, `docs/how-to/crowdsec-down.md`, `docs/failure-modes.md`, `docs/middleware-architecture.md`, `docs/modsecurity.md`, `docs/rate-limit.md`; seven devdocs; eight specs.

### Reproduce

Not a defect. What was measured, with throwaway programs outside the repository:

- **Body after the read deadline.** Once cut, the rest is lost on HTTP/1.1 and HTTP/2, compiled and under Yaegi v0.16.1. Waiting without a cut would work and needs a goroutine; the owner keeps the cut. The measurement stays as research.
- **Body over the ModSec limit.** The real `ReadBody` with `RejectOverLimit` and a 1 MiB limit, then forwarded: whole (hash compared) for 1.1 and 8 MB, with and without `Content-Length`, on HTTP/1.1 and HTTP/2, when full duplex is on. Without full duplex HTTP/1.1 breaks. `enableFullDuplexForUnreadClientBody` already turns it on before `next` for exactly this body.
- **Cost of the leg states always on.** `BenchmarkServeHTTP_legStates`, four legs in process, compiled: 2975 to 3051 ns and 55 allocations without, 3423 to 3507 ns and 64 allocations with (6 runs each). About 0.5 us per request. On Yaegi v2 an earlier lab measured the same bookkeeping at 0.5 to 0.6 us (`devstate/2026/12/2026-12-27-failed-open-legs-header/explore.md`). Against a backend call it does not count.
- **A removed key.** Already measured on Traefik v3.7.19 (`knowledge/research/ext_traefik_plugins_config-decode`): a key with no field is dropped in silence, the middleware builds and serves, and nothing is logged. Not measured with this key, nor on v3.8.

### Outside facts

`knowledge/research/std_go_net-http_body-read-deadline` (section added by this run), `ext_traefik_plugins_config-decode`, `ext_traefik_plugins_response-header`, `std_go_net-http_full-duplex`, `ext_crowdsec_appsec_bot-detection`, `ext_traefik_plugins_body-read-deadline`.

## Decisions

### Where the decision lives

`ServeHTTP` sets the mode before each step: the source (`rules`, `l`, `rl`, `as`, `ms`) and whether it observes. The four writers ask the mode once, **before** any side effect (dropped metrics, header, status, cookie, template, siteverify). Observing, they keep the verdict if it is the first one of the request and report "not written"; the caller then goes on as it does for a passthrough. The ban writers return a bool for that.

- A failure or backoff action needs no code of its own: it ends in the same writers, so rule 3 follows, and the header says what the action would have been.
- Side effects that happen before a writer and need the mode: `Retry-After` in `answerRateLimit`, and the `warnCaptchaSuperseded` WARN. Neither runs while observing.
- The record exists when a header name is set or the router observes something. A router with neither keeps a nil pointer and computes nothing. With observe mode and no header name it carries the mode only.
- Rejected: a `ResponseWriter` that swallows the answer. The captcha gate would call siteverify and spend the visitor's token, `readFieldFromRequest` would cut the body at 1 MiB, and dropped metrics, cookies and `Retry-After` would need undoing.
- Rejected: `if observe` at each of the 21 writer calls. Easy to miss one, and a missed one blocks a visitor.
- Rejected: legs return a verdict value and one function applies it. The cleanest shape, but it rewrites every leg, which nobody asked for.

### Header format

The owner rejected a format of its own for observed verdicts (`would-*`): dashboards that read today's values must work in simulation.

- An observed verdict writes the members enforcement would write (`a`, `r`, `o` or `b`), then `rules` and the leg states, then `m=observe`, always last.
- The first step that would have answered wins. Later ones show in the leg states only.
- A later real answer replaces it and has no `m`. So `m=observe` always means that the plugin let this request through.
- `m=observe` is never with `a=pass`.
- The leg states always follow when there is a header name. An observed leg keeps `block`, `fail` or `backoff`: the state says what happened to the leg, never what was done.

| Situation | Header |
| --- | --- |
| LAPI observed, CrowdSec ban | `a=ban,r=lapi,o=CAPI,l=block,rl=ok,as=ok,ms=ok,m=observe` |
| Global, LAPI and bucket `login` would have acted | `a=ban,r=lapi,o=CAPI,l=block,rl=block,as=ok,ms=ok,m=observe` |
| LAPI observed, then ModSec enforces and blocks | `a=ban,r=modsec,l=block,rl=ok,as=ok,ms=block` |
| AppSec observed and down, failure action `ban` | `a=ban,r=appsec-failure,l=ok,rl=ok,as=fail,as-r=down,ms=ok,m=observe` |
| Global, ban rule `deny-admin` | `a=ban,r=rules,rules=deny-admin,l=ok,rl=ok,as=ok,ms=ok,m=observe` |
| ModSec observed, body over the limit | `a=error,r=body-too-large,l=ok,rl=ok,as=ok,m=observe` |
| Global, unreadable client IP | `a=error,r=client-address,m=observe` |
| Nothing would have acted | `a=pass,l=ok,rl=ok,as=ok,ms=ok` |

The header is set right before `next`, as `setLegStatesPassHeader` does, so the documented limits (an application that sends the same name adds a second value, 103, two plugin middlewares, caches) stay.

### Live contract

`core_plugin_middleware_bouncer`, `core_plugin_middleware_captcha-routing`, `core_plugin_modsecurity_inspect`, `core_plugin_lapi_failure-action`, `core_plugin_ratelimit_client`, `core_plugin_ratelimit_buckets`, `build_e2e_pester_crowdsec-stack`, and a new leaf for the observe mode.

## Open questions

- Q: What does the redirect of a leftover captcha form write?
  Rank: additive asked — one new reason; owner decision of 2027-01-01 on captcha forms
  Decision: assumed — `a=captcha,r=unchecked` and the leg states, without `m`, because the plugin did answer. Not `r=solved`: nothing was validated, and a dashboard that counts solves would count it. A later enforcing captcha still validates its own form, so the redirect happens only right before `next`, with a usable captcha, no `bypassCaptcha` rule, and a `Content-Length` (a stream is never read for the marker).
  By: explore

- Q: Where does the observe decision live?
  Rank: bounded asked — 21 production writer calls and 11 in tests, all in `pkg/bouncer` (roots: `pkg`, module root); Desired rules 2 and 3
  Decision: resolved — mode set per step in `ServeHTTP`, read by the four writers before any side effect. See "Where the decision lives".
  By: explore

- Q: What is the header format of an observed verdict?
  Rank: additive asked — one new member; Desired rule 6
  Decision: resolved — owner: today's members plus `m=observe` last, first verdict wins, a real answer replaces it. See "Header format".
  By: explore

- Q: How does `bouncerRemediationHeadersLegStates` go away?
  Rank: bounded asked — 4 production lines of the setting, 48 and 5 e2e routers, and the test files listed under Call sites; Desired rule 6b
  Decision: resolved — owner: the setting is removed and the states are always on with a header name. The off branch of every exit goes, so the 413, the 404 and the 502 always carry `a=error`. Tests read members by key where the states are not their subject.
  By: explore

- Q: Is the always-on cost acceptable?
  Rank: additive asked — measured on the existing benchmark; Desired rule 6b
  Decision: resolved — yes: about 0.5 us and 9 allocations per request, and nothing without a header name.
  By: explore

- Q: What does a router write that uses no leg?
  Rank: additive asked — today's value with the setting on; Desired rule 6b
  Decision: resolved — `a=pass,l=off,rl=off,as=off,ms=off`. A trusted client stays `a=pass,r=trusted`, and a disabled bouncer writes nothing.
  By: explore

- Q: What do the 413 and the 502 write when they are let through?
  Rank: additive asked — same values plus `m`; Desired rules 5 and 6
  Decision: resolved — `a=error,r=body-too-large,...,m=observe` and `a=error,r=client-address,m=observe`, unless an earlier step already has the first verdict. ModSec then has no `ms` member, as today for a body it did not judge: that is how a request it did not inspect is told apart.
  By: explore

- Q: Do the states of observed legs stay `block`?
  Rank: additive asked — no change; Desired rule 6
  Decision: resolved — yes. `a=...,m=observe` says what was done, the state says what the leg said.
  By: explore

- Q: Do more visitors see the header?
  Rank: bounded asked — every router with a header name; Desired rule 6b
  Decision: assumed — yes, requests that pass now carry it, and it names the protections in use and the ones that are down. It follows from rule 6b. The docs already explain how to keep it in the log only (`traefik-swapheaders`); the migration note says it.
  By: explore

- Q: What happens to a body that misses the read deadline?
  Rank: additive asked — no change; owner decision of 2027-01-01
  Decision: resolved — today's cut and HTTP 400 in every mode, with `a=error,r=body-read-timeout` and no `m`. `pkg/wafhop` does not change. A router in observe mode still needs the bypass rule for streaming routes, and the docs say so.
  By: explore

- Q: What happens on the entry point read timeout, a broken client body, and a client that left?
  Rank: additive asked — no change; Desired rule 5
  Decision: resolved — today's answers in every mode (400 or 499), without `m`. They replace an earlier observed verdict.
  By: explore

- Q: How is a body over `modsecBodyLimit` let through, and at what memory cost?
  Rank: additive asked — a branch in `serveModSec`; Desired rule 5
  Decision: resolved — return "not written". `bufferBody` has already put the prefix and the unread rest back, for known and unknown lengths, and full duplex is turned on before `next`. Memory is at most the limit plus one byte, held until the application has read it.
  By: explore

- Q: Is a failure or backoff that would have blocked reported too?
  Rank: additive asked — same members; Desired rules 3 and 6
  Decision: resolved — yes, with its own reason. With action `passthrough` nothing would have acted, and the value is `a=pass`.
  By: explore

- Q: Which `FailureAction` does an observed AppSec pass to `Query`?
  Rank: additive asked — no change to `appsec.Policy.FailureAction`; "Points explore must settle", third
  Decision: resolved — the router's own. In `Query` the action only picks the result and has no other effect, the body limit included.
  By: explore

- Q: What does an observed AppSec do under `/crowdsec-internal/challenge/`?
  Rank: additive asked — a condition in the AppSec relay; "Points explore must settle", first
  Decision: assumed — relay AppSec's `challenge` answers there as today (scripts and the submit result), and keep the 404 when nothing answers. They are CrowdSec's own endpoints, not a page in front of the site. A 404 would break the challenge of an enforcing router on the same host whose callbacks land on this one. Any other verdict there is observed and then gets the 404. No other path gets a challenge page.
  By: explore

- Q: Does an observed captcha check whether the visitor already solved it, Redis included?
  Rank: additive asked — the gate runs as today up to its writes; owner decision of 2027-01-01
  Decision: resolved — owner: solved captchas are not reported. In gate mode `ip` only Redis knows, so it is read when a captcha is due, as today. Siteverify is never called.
  By: explore

- Q: And a captcha widget asset?
  Rank: additive asked — no change; "Points explore must settle", second
  Decision: resolved — it goes to `next` as today, with `a=pass`, because the gate lets it through when enforcing too.
  By: explore

- Q: How does a `captcha` action rule combine with an AppSec captcha or challenge?
  Rank: additive asked — the existing precedence is kept; "Points explore must settle", fourth
  Decision: resolved — the rule keeps replacing those two verdicts in every mode. Global: the value is `a=captcha,r=rules,...,m=observe`, and ModSec runs next. AppSec observed alone: the rule still serves its captcha, without `m`, and an AppSec ban shows as `as=block`.
  By: explore

- Q: After an observed `ban` rule, do the other matching rules apply?
  Rank: additive asked — reads fields `Fold` already fills; Desired rule 4
  Decision: assumed — the `bypass*` ones do, because rule 4 keeps them working in every mode. `rules=` keeps naming the ban rule alone, as today, so a leg can be `bypass` with no bypass rule named.
  By: explore

- Q: Are the buckets after an observed one still counted?
  Rank: additive asked — no change to `Charge`; "Points explore must settle", fifth
  Decision: resolved — no. The walk stops where it stops when enforcing, so the counts are the same.
  By: explore

- Q: Do the legs' existing log lines stay for an observed verdict?
  Rank: additive asked — no line added; Desired rule 6
  Decision: assumed — yes, except WARN `warnCaptchaSuperseded`, which would say that a captcha rule lost to a ban nobody got.
  By: explore

- Q: What counts in the usage metrics?
  Rank: additive asked — the writers ask the mode before `recordDropped`; Desired rule 7
  Decision: resolved — processed counts as today, dropped requests and bytes do not.
  By: explore

- Q: What does the startup WARN say when a setting names a leg the router does not use?
  Rank: additive asked — one new WARN; Desired rule 8
  Decision: assumed — one WARN with `observed` (the steps that really observe, `rules` included in global mode) and, when there are any, `notInUse`. Without a header name it adds that observed verdicts are reported nowhere. It is not an error.
  By: explore

- Q: Who owns the client address of a request whose address cannot be read?
  Rank: additive asked — no new identity; Desired rule 5
  Decision: resolved — `ip.GetRemoteIP` stays the only owner. In global mode the request goes to `next` without one; no leg, rule, or processed metric runs, and nothing is guessed.
  By: explore

- Q: How does removing bucket `action: log` land?
  Rank: bounded asked — 8 production and 15 test lines plus the files listed under Call sites; Desired rule 10
  Decision: resolved — remove the constant, `ExceededBucket`, `Verdict.Exceeded`, the INFO line and its tests. The error names `ratelimit` and `captcha`. The e2e route `/rate-limit-log/` becomes an observing router.
  By: explore
