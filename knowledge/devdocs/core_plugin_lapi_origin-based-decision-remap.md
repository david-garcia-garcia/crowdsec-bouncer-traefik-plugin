# OriginBasedDecisionRemap

## Language

**OriginBasedDecisionRemap**:
Public Traefik Config `map[string]map[string]string` (`bouncerOriginBasedDecisionRemap`) copied onto each `bouncer.Bouncer` at `New`. Outer key is a metrics origin. Inner key is the original LAPI type (`ban` or `captcha`). Inner value is `captcha` or `pass`. Empty is a no-op. One hop on the stored letter at ServeHTTP; `pass` is no LAPI remediation (AppSec still runs). LAPI and the DecisionStore keep the original kind.
_Avoid_: remapping at stream Put or live cache, matching raw `decision.Origin` without `MetricsOrigin`, putting this table on the reclaim Open key, chaining two edges, calling `pass` allow, copying the table onto `lapi.Client`, originBasedDecisionRemap

**lists prefix match**:
Config key `lists` matches metrics origin `lists` and any `lists:<name>`. Key `lists:<name>` matches only that list and wins over `lists`. Other keys are exact equality on the metrics origin.
_Avoid_: treating `lists:foo` as a prefix of other lists, case-fold match

## Overview

Stream Ip/header, stream Range, and live/none query store ingest kind: `RemediationValue` for `ban`/`captcha`, and the remediation fallback (`lapiRemediationFallback`, default ban; `core_plugin_lapi_remediation-fallback.md`) for any other type. Each router applies `applyOriginBasedDecisionRemap` after a successful lookup or live query. Live strongest pick uses ingest kind so a still-ban (including an unknown type under fallback ban) wins in the shared cache; under `ignore` an unknown type is never picked. Two Bouncers on one Client may disagree.

## How to use

- Copy trimmed weaken edges in `bouncer.New` (`copyOriginBasedDecisionRemap`). Do not hash them into `SessionKey` or live `Key`. Do not copy them onto `lapi.Client`.
- Store with `MetricsOrigin` then `ingestRemediationKind` on stream Put, Range upsert, and live query. `RemediationValue` stays empty for unknown types so remap to-tokens can mean "not a code".
- After a successful `LookupRemediation` or `LiveLookup`, call `appliedLAPIRemediation` before `IsActiveRemediation`. Resolve packed origin ids when the table is non-empty.
- Pass the request's `httprule.ActionMatch`. When a `bypassCaptcha` action rule matched (`core_plugin_middleware_action-rules.md`), an edge `ban: captcha` is not applied and the stored ban stays a ban: the captcha would be bypassed and the ban would end as a pass. `ban: pass` and `captcha: pass` still apply.
- Empty table: ban stays `t`, captcha stays `c`. Unknown type stores as the remediation fallback letter at ingest (default ban `t`; `c` under captcha; not stored under ignore) and TRACE-logs `handleStreamCache:unknownType`. `pass` applies as `NoBannedValue`.
- Remap follows the stored letter: an unknown type stored as captcha follows `captcha` edges, one stored as ban follows `ban` edges. Under `ignore` there is nothing to remap.
- Reject invalid edges in `ValidateParams`. Do not require `captchaProvider`; missing provider still falls back to ban rendering for applied captcha.

## Pattern snippet

```go
kind, origin, originID, err := b.lapiClient.LookupRemediation(req.IPAddrString(), req.IPAddr(), scopes)
// ... handle err ...
kind, origin = b.appliedLAPIRemediation(match, kind, origin, originID)
```

## Key files

- `pkg/configuration/configuration.go` (`BouncerOriginBasedDecisionRemap`)
- `pkg/configuration/origin_based_decision_remap.go`
- `pkg/bouncer/origin_based_decision_remap.go`
- `pkg/bouncer/bouncer.go` (`New` copy)
- `pkg/bouncer/bouncer_serve_lapi.go` (`serveLAPI` apply)
- `pkg/lapi/client_decisions.go` (`ingestRemediationKind`)
- `pkg/lapi/client_stream.go`

## Gotchas

- Config `lists` remaps every list; `lists:firehol_level1` remaps one list.
- Two routers sharing a Client each apply their own table.
- Match is exact except the `lists` prefix rule. `capi` does not match `CAPI`.
- `CAPI: {ban: captcha, captcha: pass}` applies a stored CAPI ban as captcha; it does not chain to pass.
- `whitelist` and `allow` are not valid CrowdSec decision types and are an inadequate way to manage whitelists: the LAPI stream says WHAT TO BLOCK, not WHAT TO ALLOW. Neither is a remap edge nor an allow; use parser whitelists or LAPI allowlists (`cscli allowlists`).
- Lookup still collapses on stored (LAPI) strength: an Ip ban skips Range membership before this router remaps.
