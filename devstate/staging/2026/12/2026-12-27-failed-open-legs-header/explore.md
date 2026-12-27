# Explore

## Concepts

### Units this change touches

- `pkg/configuration/configuration.go`: one new bool on `Config`, next to `BouncerRemediationHeadersCustomName`.
- `pkg/bouncer/remediation_header.go`: owner of every header value. Gains the leg keys and values, "note a leg state", and "finish the value".
- `pkg/bouncer/bouncer.go` `ServeHTTP`: clears the header at entry, writes the trusted-client value, the 502 value, and `a=pass` before `next`.
- `pkg/bouncer/bouncer_serve_lapi.go`, `bouncer_serve_ratelimit.go`, `bouncer_serve_appsec.go`, `bouncer_serve_appsec_verdict.go`, `bouncer_serve_modsec.go`: each leg notes its state once, where it classifies its outcome, before it calls a writer.
- `pkg/bouncer/bouncer_serve_captcha.go`, `pkg/captcha/captcha.go`: the solved value comes from the bouncer, as the challenge value does today.
- `pkg/appsec/query.go`: `Response` tells an allow from a failure passthrough.
- `pkg/lapi`: read accessor for "a stream load has finished" (`Store.StreamReady` exists in `pkg/decisionstore/store.go`; `lapi.Client` does not expose it).

```
ServeHTTP  (feature on: delete the header first)
  trusted ------------------------> a=pass,<used leg>=bypass...  -> next
  ban rule -----------------------> a=ban,r=rules
  LAPI   -> note lapi=...     --+
  rate   -> note ratelimit=...  |   the response header holds ",lapi=ok,ratelimit=ok"
  AppSec -> note appsec=...     |   until a writer puts "a=...,r=..." in front
  ModSec -> note modsec=...   --+
     | a writer answers: setRemediationHeader / AppSec relay / captcha page / solved redirect
     | nobody answers:   a=pass + states -> next
```

### Call sites (roots searched: `pkg/`, `zzz*.go`, `plugin.go`; `vendor/` excluded)

- `setRemediationHeader`: 6 production calls. `formatRemediationHeader`: 4 production calls, 1 test call.
- `captcha.Client.ServeHTTP`: 1 production call, 32 test calls. `WriteSolvedRedirect`: 1 production call, 2 test calls.
- `appsec.Client.Query`: 1 production caller (`applyAppsecServeHTTP`); its signature does not change.
- 40 functions of `pkg/bouncer` take the `ResponseWriter`; none changes its signature with the chosen seam.

### Reproduce

- By reading, not run against the full plugin: every passthrough path returns `false` with nothing written (`applyBackOffAction`, `applyFailureAction`, `applyRateLimitAction`, `applyModsecFailureAction`, `resultForFailureAction`). Live specs and e2e state it: `openspec/specs/core_plugin_modsecurity_inspect/spec.md` "Default passthrough on sidecar 5xx", `tests/e2e/real/rate_limit_shared.Tests.ps1` line 212.
- Header behavior around `next`: run in a lab, below.

### Lab: a header set before `next` (Traefik v3.8.3, Yaegi v2, HTTP/1.1, 2026-12-27)

A local plugin sets `cs-remediation` and calls `next`, or answers 403. A Go backend answers. Access log JSON, header kept. Traefik logged `Loading plugin with Yaegi v2`. The containers and the network are removed. The lab runs a probe plugin, not this plugin.

| Case | Visitor gets | Access log |
| --- | --- | --- |
| Allowed, 200 | the plugin's value | `downstream_` and `origin_` carry it |
| Backend refused the connection, 502 | the plugin's value | both carry it |
| Plugin answers 403 | the plugin's value | `downstream_` only |
| Backend sends the same name | two header lines, the plugin's first | one field, `a=pass,lapi=ok,from-backend` |
| Two plugin middlewares, same name | the inner value only | the inner value only |
| WebSocket upgrade, 101 | the plugin's value | `downstream_` carries it |
| Backend sends 103 Early Hints, then 200 | the value on the 103, nothing on the 200 | **nothing** |
| `headers` middleware before the plugin, empty `customResponseHeaders` value | removed (200, 403, 502), the backend's own value too | **removed as well**, from `downstream_` and `origin_` |
| Same `headers` middleware, 101 or 103 | **not removed** | 101: carries it. 103: nothing |
| `headers` middleware after the plugin | removed | removed |

Consequences:

- A `headers` middleware cannot hide the header from visitors and keep it in the access log. It removes both. `traefik-swapheaders` as the outermost middleware does both; see "Lab: header in the log only".
- A backend that sends the same name adds a second value. In a Structured Fields dictionary the last duplicate key wins, so a backend can overwrite keys. Pick a name the backend does not send.
- With a 1xx answer the header is lost. Cause: `httputil.ReverseProxy` clears the response header map after it relays a 1xx (Go 1.25.6 `reverseproxy.go`, `Got1xxResponse`).
- Not tested: HTTP/2, HTTP/3, a CDN cache.

### Lab: header in the log only

Traefik v3.8.3 on Yaegi v1 and on v2 (same results on both), this branch and `traefik-swapheaders` v1.0.0-beta.1 as local plugins, a mock AppSec, a Go backend. `swapheaders` runs on the entry point, followed by a `headers` middleware with an empty `customRequestHeaders` value for the header.

| Case | Visitor gets the header | Access log |
| --- | --- | --- |
| Allowed 200, ban 403, 502 with `retry` | no | `request_` carries it |
| Router with `retry`, `buffering`, both, or `compress` | no | `request_` carries it; `buffering` also leaves `origin_` |
| 103 then 200 | no, on neither | `request_` carries it |
| WebSocket 101 | **yes** | `downstream_` carries it |
| Server-sent events | no | `request_` carries it; the first event arrives at once |
| Client sends the header, with the `headers` middleware (after or before `swapheaders`) | no | only the bouncer's value |
| Client sends the header, without it | no | **the client's value first**, then the bouncer's |
| `swapheaders` behind `retry` or `buffering` | no | **nothing** |
| `mirroring` service | no | `request_` carries it; **the mirrors receive the header**, the main service does not |

Load, 24 clients for 20 s on each of `mirroring`, `retry` plus `buffering`, and a plain route: 382 307 requests on v1 and 487 670 on v2, no error, no panic, no value reached the client, and every log line has the value of its own request.

### Lab: cost (same Traefik, Yaegi v2, 50 000 iterations, 3 rounds, four legs)

| Option | On, per request | Off, per request |
| --- | --- | --- |
| Pointer to a small struct, one build at the end | 508 to 601 ns | 131 to 145 ns |
| Response header as the accumulator | 1176 to 1238 ns | 104 to 109 ns |

The figures cover the bookkeeping only. Allocations were not counted; the off path is one boolean check and builds no string.

### Outside facts

- `knowledge/research/ext_traefik_plugins_response-header/` (created by this run).

### Specs and devdocs with the no-header rule

`openspec/specs/core_plugin_middleware_bouncer/spec.md` is the owner: requirement "Structured remediation header values" (line 298, and scenarios "GetRemoteIP error is HTTP 502" and "Pass path still omits the header"), line 76 (missing rate-limit client), line 209 (solved value written "inside captcha"), line 711 (ModSec gate skip), line 732 (`bypassCaptcha`).

Others that state it:

- `core_plugin_lapi_failure-action` line 128, `core_plugin_ratelimit_client` line 119, `core_plugin_modsecurity_inspect` lines 71, 139 and 161.
- `core_plugin_middleware_captcha-routing` line 82 and `core_plugin_middleware_captcha-widget` line 34: the solved value is exactly `a=captcha,r=solved`. `core_plugin_ratelimit_buckets` lines 187 and 197: the same.
- `build_e2e_pester_crowdsec-stack` lines 184, 235, 279, 286 and 338: true for those routes with the setting off. No change.

Devdocs: `core_plugin_middleware.md` ("Remediation header" term, line 73), `core_plugin_middleware_action-rules.md` line 68, `core_plugin_middleware_captcha-routing.md` line 48, `core_plugin_middleware_captcha-widget.md` line 29, `core_plugin_modsecurity_inspect.md`, `core_plugin_appsec.md`, `core_plugin_ratelimit.md`.

Docs beyond the requirement's list: `docs/rate-limit.md` line 267, `docs/how-to/captcha-off-api-routes.md` line 16, `examples/modsecurity/README.md` line 39 (setting off there: no change).

### Correction to the requirement

It says a captcha action rule replaces AppSec. `applyCaptchaRuleServeHTTP` queries AppSec first unless the rules skip it, and shows the captcha when AppSec did not write. AppSec therefore has a state of its own on those requests.

## Decisions

- **Seam: the response header accumulates.** With the feature on, `ServeHTTP` deletes the header, each leg appends `,<leg>=<state>`, and every writer puts `a=...,r=...` in front of what is there. The state belongs to this response, lives on no shared object, and changes none of the 40 functions that take the writer.
- `setRemediationHeader` is the single place that joins. The AppSec relay reads the noted states before it copies `user_headers`, because that copy can overwrite the same name.
- The key order is the run order: `lapi`, `ratelimit`, `appsec`, `modsec`.
- The bouncer passes the solved value into `captcha.ServeHTTP` and `WriteSolvedRedirect`. The constant leaves `pkg/captcha`; the closed table already belongs to the bouncer.
- `appsec.Response` gains one field, not decoded from JSON (`json:"-"`), set only by `resultForFailureAction` for `passthrough`.
- A leg notes its state once, before it applies any action. The action never changes the state.
- Live contract: `core_plugin_middleware_bouncer` "Structured remediation header values", modified in place. The other specs listed above get the "with the leg-state setting off" condition, or a pointer to the owner.

Rejected:

- Pointer to a stack struct passed through the legs: about 0.7 us cheaper per request, but it adds a parameter to most of the 40 functions and to `captcha`.
- State on `clientrequest.Request`: its own comment keeps remediation and captcha state off that type, and it is passed by value.
- A request-context value: ruled out by the brief, and it allocates a new request.
- A `ResponseWriter` wrapper: the only option that survives a 103, but it puts interpreted code on every write and has to forward flush, hijack and deadlines.
- A sentinel error for the AppSec passthrough: it changes what `Query` returns to existing callers.

### Leg values

| Leg outcome | Value |
| --- | --- |
| LAPI: no decision from a cache or a live answer; a decision remapped to pass | `ok` |
| LAPI: ban or captcha decision, also when a solved captcha or `bypassCaptcha` lets the request pass, and also when another query of the same lookup failed | `blocked` |
| LAPI: no client, lookup error, failed Redis cache read, unhealthy stream miss, or a miss before the first stream load finished | `failure` |
| LAPI, AppSec, ModSec, rate limit: gate skip | `backoff` |
| Rate limit: under the limit, no matching bucket, dry-run (`log`) bucket over its limit, buffered window during a Redis outage | `ok` |
| Rate limit: a `ratelimit` or `captcha` bucket over its limit | `blocked` |
| Rate limit: counter error, or the named owner is missing | `failure` |
| Rate limit: the captcha page's own requests (widget asset, challenge form) | `bypass` |
| AppSec: 200, also oversized or with no readable action | `ok` |
| AppSec: ban, captcha, challenge or an unknown action | `blocked` |
| AppSec: no client, unreachable, 401, 500, unexpected status, or a 403 with no readable action | `failure` |
| ModSec: 2xx / 3xx or 4xx / no client or no verdict | `ok` / `blocked` / `failure` |
| Any used leg skipped by an action rule or a trusted client | `bypass` |
| Router does not use the leg; an earlier answer; the client's body or connection failed before a verdict | key missing |

## Open questions

- Q: Which value does `lapi` take for each LAPI failure, given that `failure` hides which one happened on a passed request?
  Rank: additive asked — new key values; requirement "Requested behavior" fixes the five values
  Decision: assumed — `failure` for an unreachable LAPI, an unhealthy stream and a failed cache read. The Traefik log tells them apart: `stream became unhealthy`, `serveLAPI:Get`, and DEBUG `serveLAPI:LiveLookup`. When an action answers, `r` still names the failure.
  By: explore
- Q: What does `lapi=ok` mean in stream and alone mode before the first load, and with a stale list?
  Rank: additive asked — new read accessor on `lapi.Client`; "`ok` must mean a real verdict"
  Decision: assumed — a client is built healthy (`isCrowdsecStreamHealthy: 1`), so a miss before the first load passes today. It reports `failure`, although no failure action applied. After one finished load a miss is `ok` while the stream counts as healthy. With `lapiUpdateMaxFailure: -1` that `ok` can come from an old list; the docs say so.
  By: explore
- Q: What is the setting's name, and what happens when it is on without a header name?
  Rank: additive asked — new `Config` field; "Opt-in through its own setting"
  Decision: assumed — `bouncerRemediationHeadersLegStates`, bool, default `false`. Without `bouncerRemediationHeadersCustomName` it has no effect; startup does not fail and logs nothing. The docs state the dependency.
  By: explore
- Q: How does the state travel through the legs to every header writer?
  Rank: bounded asked — changes `captcha.ServeHTTP` (1 production, 32 test calls) and `WriteSolvedRedirect` (1 production, 2 test calls), roots `pkg/`, `zzz*.go`, `plugin.go`; "The leg keys are also appended to ban, captcha and error values, and to relayed AppSec answers"
  Decision: assumed — the response header is the accumulator. Measured at about 1.2 us per request on Yaegi v2 with four legs.
  By: explore
- Q: How does the bouncer see an AppSec failure passthrough?
  Rank: additive asked — new field on `appsec.Response`; "Find the smallest change that makes it visible"
  Decision: assumed — one field set by `resultForFailureAction`. `Query` keeps its signature and still returns an allow.
  By: explore
- Q: What does the header say on the plugin's own 413, 404 and 502 answers?
  Rank: additive asked — new reasons, only with the feature on; "EVERY response of the router carries the header"
  Decision: assumed — `a=error,r=body-too-large` (413, no `modsec` key), `a=error,r=challenge-unanswered` (404, with the `appsec` state) and `a=error,r=client-address` (502, no leg keys). With the feature off they carry no header, as today.
  By: explore
- Q: Which value does a router get whose named rate-limit owner is missing?
  Rank: additive asked — `rateLimitLeg.subscribed` already exists; "All four legs"
  Decision: assumed — `failure`, for a subscribed router with no client. The request still passes and nothing else changes. A router that does not subscribe has no key.
  By: explore
- Q: Which value does a leg take when the client's body or connection failed?
  Rank: additive asked — "`error` is avoided because `a=error` already means a client body error"
  Decision: assumed — no key for that leg; `r` tells what happened. Legs that ran before keep theirs.
  By: explore
- Q: What do ban and captcha action rules report?
  Rank: additive asked — "rules that ban before any leg runs"
  Decision: assumed — a ban rule: `a=ban,r=rules` and no leg keys. A captcha rule: `a=captcha,r=rules` with the states of LAPI, the rate limit and AppSec, and no `modsec` key. When the visitor already solved the captcha the request continues, and ModSec reports too.
  By: explore
- Q: What does a passed request report when a leg asked for a captcha the visitor already solved, or that `bypassCaptcha` waived?
  Rank: additive asked — "The leg value is the state of the leg, not the action taken"
  Decision: assumed — `blocked` with `a=pass` for a verdict; `failure` or `backoff` with `a=pass` for a failure or backoff action `captcha`. Whether a request was stopped is read from `a`, never from a leg value.
  By: explore
- Q: What does a LAPI decision remapped to pass report?
  Rank: additive asked — new key value for `bouncerOriginBasedDecisionRemap`
  Decision: assumed — `ok`: the remap is part of this router's LAPI step, so its verdict here is to allow.
  By: explore
- Q: Which value do the captcha page's own requests get for the rate limit?
  Rank: additive asked — "challenge-form answers" in "To settle in explore"
  Decision: assumed — `bypass`. No bucket is charged, so the leg was skipped on purpose. This widens the ask's meaning of `bypass` (action rule or trusted client); no sixth value is added.
  By: explore
- Q: Is a buffered rate-limit window during a Redis outage `ok`?
  Rank: additive asked — "buffered window during a Redis outage"
  Decision: assumed — `ok`. The counter returns no error and each replica decides on its local count. The ERROR `crowdsec ratelimit redis unavailable` reports the outage. The docs state this limit.
  By: explore
- Q: Which value does an AppSec 403 with no readable action get?
  Rank: additive asked — "Same word as the existing `r=<leg>-failure`"
  Decision: assumed — `failure`, to agree with the existing `r=appsec-failure`, although the docs call that 403 a block. A 200 with no readable action is `ok`: the AppSec protocol defines 200 as allowed.
  By: explore
- Q: What happens when the backend or the sidecar sends the same header name, or two bouncers are chained?
  Rank: additive asked — "Header written before `next.ServeHTTP`" in "To settle in explore"
  Decision: assumed — no code for it. A backend value is added next to the plugin's (measured), a ModSec block's own value replaces it (`WriteBlock`, today's rule), and the inner bouncer's value wins in a chain (measured with the probe). The docs tell operators to use a name nothing else sends.
  By: explore
- Q: Is losing the header on a 103 Early Hints answer acceptable?
  Rank: additive asked — "EVERY response of the router carries the header"
  Decision: assumed — yes, as a documented limit. Any header a middleware sets before `next` is lost the same way, and the fix is a writer wrapper. WebSocket upgrades keep the header.
  By: explore
- Q: Can a `headers` middleware hide the header from visitors and keep it in the access log?
  Rank: additive asked — "Do not claim either way in the docs without evidence"
  Decision: resolved — no. It removes the header from the log too, and it does not remove it from a 101 or 103 answer. `traefik-swapheaders` as the outermost middleware does, except on a 101; the docs give the setup.
  By: explore
- Q: What about a cache or CDN that stores the header with a passed response?
  Rank: additive asked — "A cache or CDN in front may store the header with a passed response"
  Decision: assumed — not tested. The docs warn that a cached page can show the states of the request that filled the cache. The plugin does not change `Cache-Control` on passed responses.
  By: explore
- Q: Does a disabled bouncer report anything?
  Rank: additive asked — "EVERY response of the router"
  Decision: assumed — no header with `bouncerEnabled: false`: the middleware does nothing there and uses no leg.
  By: explore
- Q: What does a relayed AppSec answer carry when its action has no character the header can hold?
  Rank: additive asked — "EVERY response of the router carries the header"; without a rule the value would be the leg states alone
  Decision: resolved — `a=unknown,r=appsec`, then the leg states, so every value starts with `a=`. With the feature off that answer carries no header, as today.
  By: implement
- Q: Does Traefik's own 500 after a panic inside a leg have to carry a finished value?
  Rank: additive asked — "no response ever leaves with an unfinished value"
  Decision: assumed — no. The plugin does not write that response, and a recover on every request is not worth it. By reading, not reproduced. Every response the plugin writes and every request it hands to `next` is covered.
  By: propose
