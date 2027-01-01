# Explore

## Concepts

### Units

| Unit | Path | Job in this change |
| --- | --- | --- |
| `Config` | `pkg/configuration/configuration.go` | Five booleans, default `false`. |
| `Bouncer` | `pkg/bouncer/bouncer.go` | Holds which steps observe; sets the mode of each step in `ServeHTTP`; the 502; the last check before `next`. |
| `legStates` | `pkg/bouncer/remediation_header.go` | The per-request record every leg already receives. Gains the mode of the running step and the `would` members. |
| Ban writer | `handleBanStatusServeHTTP`, `bouncer_serve_remediation.go` | Every ban of every leg, rule, failure and backoff ends here. |
| Captcha gate | `handleCaptchaKindServeHTTP`, `bouncer_serve_captcha.go` | Every captcha ends here. |
| AppSec relay | `handleAppsecResponseServeHTTP`, `bouncer_serve_appsec_verdict.go` | Challenge pages and unknown actions. |
| ModSec block and 413 | `serveModSec`, `bouncer_serve_modsec.go` | The sidecar's page, and the plugin's own 413. |
| Body read | `wafhop.ReadBody`, `pkg/wafhop/body.go` | Waits for the body; gains a wait that does not cut. |
| Bucket actions | `pkg/ratelimit` | `log` goes away. |

```
ServeHTTP
  client IP error ......... global: would=error, next      else 502
  rules: ban .............. mode = global
  LAPI .................... mode = global or LAPI
  rate limit .............. mode = global or rate limit
  AppSec .................. mode = global or AppSec
    captcha rule .......... mode = global
  ModSec .................. mode = global or ModSec
  captcha form left over .. 302 (only on a router that observes something)
  next

every answer -> ban writer | captcha gate | AppSec relay | ModSec block/413
                   mode observes: add would-<source>, return "not written"
                   mode enforces: today's code
```

### Call sites

Roots searched: `pkg`, `*.go` at the module root, `tests/e2e`, `docs`, `docs-site`, `examples`, `openspec/specs`, `knowledge/devdocs`.

- Writers (`handleBanServeHTTP`, `handleBanStatusServeHTTP`, `handleCaptchaKindServeHTTP`, `handleAppsecResponseServeHTTP`, `handleRemediationServeHTTP`): 21 production calls, 11 in tests, all in `pkg/bouncer`.
- `wafhop.ReadBody`: 2 production calls, 34 in tests. `appsec.Client.Query`: about 93 test lines. `modsecurity.Client.Inspect`: 1 production call, 10 in tests.
- `ActionLog`: 4 production lines, 9 in tests. `ExceededBucket` and `Verdict.Exceeded`: 4 and 6. Other files of rule 10 are listed in `requirement.md`, plus `openspec/specs/core_plugin_middleware_bouncer/spec.md:477`, `tests/e2e/real/rate_limit.Tests.ps1:21` and `105-111`, and `tests/e2e/real/config/dynamic/rate-limit.yml:6`, `21-25`, `89-106`.
- Consumers of the verdict header: `docs/how-to/verdict-in-access-logs.md` and the docs that quote values, the real and mock e2e, the unit tests, `core_plugin_middleware_bouncer` ("Structured remediation header values", "The verdict header can report the state of every leg"). Every one reads routers that do not observe, so their values do not change.

### Reproduce

Not a defect. What was measured, with throwaway programs outside the repository:

- **Body after the read deadline.** Cut, then read deadline reset, then forward: the body is lost on HTTP/1.1 and HTTP/2, because the read error is sticky (on HTTP/1.1 the request context is canceled too). Waiting without a cut and handing the read in flight to `next`: 204800 of 204800 bytes on both protocols, context intact, and a message-by-message echo works. Same results compiled (Go 1.25.6) and under Yaegi v0.16.1. Not measured: Yaegi v2, HTTP/3, a real Traefik binary.
- **Body over the ModSec limit.** The real `ReadBody` with `RejectOverLimit` and a 1 MiB limit, then forwarded: whole (hash compared) for 1.1 and 8 MB, with and without `Content-Length`, on HTTP/1.1 and HTTP/2, when full duplex is on. Without full duplex HTTP/1.1 breaks. `enableFullDuplexForUnreadClientBody` already turns it on before `next` for exactly this body.

### Outside facts

`knowledge/research/std_go_net-http_body-read-deadline` (section added by this run), `std_go_net-http_full-duplex`, `ext_crowdsec_appsec_bot-detection`, `ext_traefik_plugins_body-read-deadline`.

## Decisions

### Where the decision lives

`ServeHTTP` sets the mode before each step: the source (`rules`, `l`, `rl`, `as`, `ms`) and whether it observes. The four writers ask the mode once, **before** any side effect (dropped metrics, header, status, cookie, template, siteverify). Observing, they add one `would` member and report "not written"; the caller then goes on as it does for a passthrough. The ban writers return a bool for that.

- A failure or backoff action needs no code of its own: it ends in the same writers, so rule 3 follows, and the header says what the action would have been.
- Side effects that happen before a writer and need the mode: `Retry-After` in `answerRateLimit`, and the `warnCaptchaSuperseded` WARN. Neither runs while observing.
- The record is allocated only with leg states on or when something observes. A router that does neither keeps a nil pointer and today's cost.
- Rejected: a `ResponseWriter` that swallows the answer. The captcha gate would call siteverify and spend the visitor's token, `readFieldFromRequest` would cut the body at 1 MiB, and dropped metrics, cookies and `Retry-After` would need undoing.
- Rejected: `if observe` at each of the 21 writer calls. Easy to miss one, and a missed one blocks a visitor.
- Rejected: legs return a verdict value and one function applies it. The cleanest shape, but it rewrites every leg, which nobody asked for.

### Header format

One new member per source that would have acted, after `a`, `r`, `o`/`b` and before `rules` and the leg states:

`would-<source>=<action>;r=<reason>[;o=<origin>|;b=<bucket>|;n=<rule>]`

- Source: `l`, `rl`, `as`, `ms` (the leg keys), `rules` for an action rule, and plain `would` for the plugin itself (the unreadable client IP).
- Action and reason are the ones of the real verdict, with the same serialization. The details are Structured Fields parameters. `n` names the rule, because without leg states nothing else does.
- `a` keeps its meaning: what was done. Everything observed and passed: `a=pass`. A later leg blocks: `a=ban,r=...` of that leg, with the `would` members behind it.
- A request with at least one `would` member always carries the header, also where today's answer has none without leg states (413, 404, pass). A request without one is unchanged.
- A source acts at most once per request (ban rule and captcha rule exclude each other, see below), so the keys are unique, as a dictionary needs.
- Leg states keep saying what happened to the leg (`block`, `fail`, `backoff`), not what was done.

| Situation | Header |
| --- | --- |
| LAPI observed, CrowdSec ban, leg states off | `a=pass,would-l=ban;r=lapi;o=CAPI` |
| LAPI observed, then ModSec enforces and blocks | `a=ban,r=modsec,would-l=ban;r=lapi;o=CAPI` |
| Global, LAPI and bucket `login` would have acted, leg states on | `a=pass,would-l=ban;r=lapi;o=CAPI,would-rl=ban;r=ratelimit;b=login,l=block,rl=block,as=ok,ms=ok` |
| Global, ban rule `deny-admin` | `a=pass,would-rules=ban;r=rules;n=deny-admin` |
| AppSec observed and down, failure action `ban` | `a=pass,would-as=ban;r=appsec-failure` |
| ModSec observed, body over the limit | `a=pass,would-ms=error;r=body-too-large` |
| Global, unreadable client IP | `a=pass,would=error;r=client-address` |

- Rejected: a second `a`-like member (`obs=ban,...`): one key cannot hold several verdicts.
- Rejected: an inner list, `would=(ban;r=lapi captcha;r=ratelimit)`: harder to filter per leg in a log tool.
- Rejected: flat keys (`would-l=ban,would-l-r=lapi,would-l-o=CAPI`), the style of `as-r`. Same information, three keys per verdict. It is the closest alternative.

The header is set right before `next`, as `setLegStatesPassHeader` does, so it has the same properties: an application that sends the same name adds a second value and does not replace the plugin's; the documented limits (103, two plugin middlewares, caches) apply.

### Live contract

`core_plugin_middleware_bouncer`, `core_plugin_middleware_config-validation`, `core_plugin_middleware_captcha-gate`, `core_plugin_appsec_bot-detection`, `core_plugin_appsec_failure-action`, `core_plugin_lapi_failure-action`, `core_plugin_lapi_usage-metrics`, `core_plugin_modsecurity_inspect`, `core_plugin_wafhop_shared-request`, `core_plugin_ratelimit_buckets`, `build_e2e_pester_crowdsec-stack`. Propose picks which ones carry a delta.

## Open questions

- Q: What is the header format of an observed verdict, alone, several at once, and with a later leg that blocks?
  Rank: additive asked — new members on an existing dictionary, no existing value changes; Desired rule 6
  Decision: assumed — `would-<source>=<action>;r=<reason>...`, `a` stays what was done. Parameters over flat keys is a choice of style, cheap to change before release.
  By: explore

- Q: Where does the observe decision live?
  Rank: bounded asked — 21 production writer calls and 11 in tests, all in `pkg/bouncer` (roots: `pkg`, module root); Desired rules 2 and 3
  Decision: resolved — mode set per step in `ServeHTTP`, read by the four writers before any side effect. See "Where the decision lives".
  By: explore

- Q: Is a failure or backoff that would have blocked reported too?
  Rank: additive asked — same new members; Desired rules 3 and 6
  Decision: assumed — yes. Enforcing would have blocked that visitor, which is what the operator needs to know before switching. With action `passthrough` there is nothing to report.
  By: explore

- Q: Can a body that missed the read deadline still be forwarded whole?
  Rank: additive asked — a new way to wait beside `ReadBody`, whose 2 callers keep the cut when they enforce; Desired rule 5
  Decision: resolved — not after the cut. Yes when the wait ends without one. An observed WAF leg therefore reads on a goroutine, stops waiting at its timeout, and leaves on the request what arrived, the read in flight, and the rest. The request continues with `would-<leg>=error;r=body-read-timeout` and no WARN. An enforcing leg keeps the cut and the 400. Memory stays bounded by the leg's limit plus one 32 KiB read.
  By: explore

- Q: `core_plugin_wafhop_shared-request` (devdoc) says no `select` and no goroutine on the body path. Does the hand-off break it?
  Rank: bounded incidental — changes a written constraint of `pkg/wafhop`; 2 callers of `ReadBody` (roots: `pkg`, module root), neither changes when enforcing
  Decision: assumed — the goroutine exists only while observing, and waits on a `sync.Cond`, so there is no `select` (the construct that misbehaves under Yaegi v1). It ran under Yaegi v0.16.1. Implement must run it under Yaegi v2 and a real Traefik; if it fails there, keep the cut and the 400 and document it. The devdoc changes with the code.
  By: explore

- Q: After a hand-off, can a later leg still answer?
  Rank: additive asked — ordering inside the new path; Desired rule 2
  Decision: resolved — yes, with full duplex on: a 403 left in 300 to 350 ms with the read in flight. Without it an HTTP/1.1 response waits for the client. The bouncer turns full duplex on at the hand-off, not only before `next`. An enforcing ModSec after an observed AppSec reads the same body under its own timeout and answers 400 as today.
  By: explore

- Q: What happens on the entry point read timeout, a broken client body, and a client that left?
  Rank: additive asked — no change; Desired rule 5
  Decision: resolved — today's answers in every mode (400 or 499). The body no longer exists whole. The `would` members recorded so far are on that answer.
  By: explore

- Q: How is a body over `modsecBodyLimit` let through, and at what memory cost?
  Rank: additive asked — a branch in `serveModSec`; Desired rule 5
  Decision: resolved — return "not written". `bufferBody` has already put the prefix and the unread rest back, for known and unknown lengths, and full duplex is turned on before `next`. Memory is at most the limit plus one byte, held until the application has read it. ModSec gets no leg state, as today for a body it did not judge.
  By: explore

- Q: Which `FailureAction` does an observed AppSec pass to `Query`?
  Rank: additive asked — no change to `appsec.Policy.FailureAction`; "Points explore must settle", third
  Decision: resolved — the router's own. In `Query` the action only picks the result (allow, `ErrFailureCaptcha`, error) and has no other effect, the body limit included: AppSec always truncates, whatever the action. Passing the real one keeps the `would` member true.
  By: explore

- Q: What does an observed AppSec do under `/crowdsec-internal/challenge/`?
  Rank: additive asked — a condition in the AppSec relay; "Points explore must settle", first
  Decision: assumed — relay AppSec's answer to those paths as today (scripts and the submit result), and keep the 404 when AppSec does not answer. They are CrowdSec's own endpoints, not a page put in front of the site, and are already not counted as drops. A 404 here would break the challenge of an enforcing router on the same host whose callbacks land on this one. A ban there is observed and then gets the 404. No other path gets a challenge page.
  By: explore

- Q: Does an observed captcha check whether the visitor already solved it, Redis included?
  Rank: additive asked — the gate runs as today up to its writes; Desired rules 2 and 6
  Decision: resolved — yes, the full check, against the conductor's leaning to skip Redis. Without it a visitor who would have passed is reported as a captcha. In gate mode `ip` the cookie says nothing, so only Redis knows. It is one read, only when a captcha is due, bounded at 250 ms and by its gate, and it changes nothing. `captcha-failure`, `captcha-backoff` and `captcha-downgrade` are then reported as they would happen. Siteverify is never called.
  By: explore

- Q: What happens to a captcha form posted to a router that observes?
  Rank: additive asked — one new check before `next`, only on a router that observes something; "Points explore must settle", second
  Decision: assumed — a later leg that still enforces a captcha validates it as today. Otherwise, right before `next`, the plugin answers the same-path 302 it already uses for a second-tab submit, without siteverify and without a cookie: `a=captcha,r=unchecked` plus the `would` members. The form is the plugin's, not the application's. Answering it inside the observed leg would loop a visitor whose captcha comes from a later enforcing leg. Conditions: usable captcha, no `bypassCaptcha` rule, and a `Content-Length`, so a stream is never read for the marker. Observed legs do not charge the form and do not send it to the gate.
  By: explore

- Q: And a captcha widget asset?
  Rank: additive asked — no change; "Points explore must settle", second
  Decision: resolved — it goes to `next` as today, with no `would` member, because the gate lets it through when enforcing too.
  By: explore

- Q: How does a `captcha` action rule combine with an AppSec captcha or challenge?
  Rank: additive asked — the existing precedence is kept; "Points explore must settle", fourth
  Decision: resolved — the rule keeps replacing those two verdicts in every mode. Global: only `would-rules=captcha` is reported, and ModSec runs next. AppSec observed alone: the rule still serves its captcha; an AppSec ban shows as `a=captcha,r=rules,would-as=ban;r=appsec`.
  By: explore

- Q: After an observed `ban` rule, do the other matching rules apply?
  Rank: additive asked — reads fields `Fold` already fills; Desired rule 4
  Decision: assumed — the `bypass*` ones do, because rule 4 keeps them working in every mode and `Fold` already collects them. A `captcha` rule that also matches is not reported: when enforcing, the ban wins. `rules=` with leg states keeps naming the ban rule alone.
  By: explore

- Q: Are the buckets after an observed one still counted?
  Rank: additive asked — no change to `Charge`; "Points explore must settle", fifth
  Decision: resolved — no. The walk stops where it stops when enforcing, so the counts are the same. The docs say that a later bucket is not tried on that request.
  By: explore

- Q: Do the legs' existing log lines stay for an observed verdict?
  Rank: additive asked — no line added; Desired rule 6
  Decision: assumed — existing TRACE, DEBUG and ERROR lines stay. Two WARN lines that would be false while observing are not written: `warnCaptchaSuperseded`, and the body read timeout one, which says "request blocked".
  By: explore

- Q: What counts in the usage metrics?
  Rank: additive asked — the writers ask the mode before `recordDropped`; Desired rule 7
  Decision: resolved — processed counts as today, dropped requests and bytes do not. A relayed challenge callback is already not a drop.
  By: explore

- Q: What does the startup WARN say when a setting names a leg the router does not use?
  Rank: additive asked — one new WARN; Desired rule 8
  Decision: assumed — one WARN with `observed` (the steps that really observe, `rules` included in global mode) and, when there are any, `notInUse` (settings on for a leg this router does not subscribe to). Without a header name it adds that observed verdicts are reported nowhere. It is not an error.
  By: explore

- Q: Who owns the client address of a request whose address cannot be read?
  Rank: additive asked — no new identity; Desired rule 5
  Decision: resolved — `ip.GetRemoteIP` stays the only owner. In global mode the request goes to `next` without one; no leg, rule, or processed metric runs, and nothing is guessed.
  By: explore

- Q: How does removing bucket `action: log` land?
  Rank: bounded asked — 8 production and 15 test lines plus the docs, spec, devdoc and e2e files listed under Call sites; Desired rule 10
  Decision: resolved — remove the constant, `ExceededBucket`, `Verdict.Exceeded`, the INFO line and its tests. The error names `ratelimit` and `captcha`. The e2e route `/rate-limit-log/` becomes an observing router. Breaking in the PR title and commit; the migration note goes there only.
  By: explore
