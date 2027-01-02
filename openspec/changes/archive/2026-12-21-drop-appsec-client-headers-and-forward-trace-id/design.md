## Context

See proposal.md (Why). Units involved, all measured in this run's explore phase:

- `newAppsecForwardRequest` (`pkg/appsec/query.go`, 1 caller: `Query`) copies client headers with `wafhop.CopyEndToEndHeaders` (Add), then Sets Api-Key, Ip, Verb, Host, Uri, User-Agent, and Http-Version only when `ProtoMajor > 0`. Nothing filters the `X-Crowdsec-Appsec-` prefix.
- `appsec.Policy` (`pkg/appsec/query.go`) is built per request by the only production caller, `applyAppsecServeHTTP` (`pkg/bouncer/bouncer_serve_appsec.go`). 69 literal lines in 11 files, all empty or keyed, so a new field is additive.
- `Bouncer.ServeHTTP` (`pkg/bouncer/bouncer.go`) order: `bouncerEnabled` check, `ip.GetRemoteIP` (reads `bouncerForwardedHeadersCustomName`), trusted-client bypass (`next`), action-rule fold (reads `headers` predicates), LAPI (reads `bouncerDecisionScopeHeaders`), rate limit, AppSec, ModSec, `next`. `appsecLeg.subscribed` is set from `Subscriptions.AppSec` at `bouncer.New`.
- `trustedTraceID` (`pkg/bouncer/trustedtraceid.go`), one caller: the ban page in `handleBanStatusServeHTTP`.
- `configuration.ValidateParams` runs in `plugin.New` before any `Open`; it already compiles `bouncerActionRules`.
- CrowdSec v1.8.3 takes `X-Crowdsec-Appsec-Transaction-Id` unchecked as `request_uuid`, Coraza transaction id, and `UNIQUE_ID`; it reads and strips exactly eight names in the namespace (`knowledge/research/ext_crowdsec_appsec_transaction-id/`).

Constraints: plugin runs under Yaegi (Go 1.22 surface); every leg stays shareable (owner Open + SetAlias, subscribers Watch) and the AppSec leg identity (`identityFrom`, `pkg/appsec/session.go`) must not grow.

## Goals / Non-Goals

**Goals:**
- One namespace rule, one predicate, applied to the AppSec copy (protocol guarantee) and to the inbound request on AppSec routers (backend guarantee).
- One trace id value per request feeding both the ban page and AppSec.
- A configuration that could never work under the strip fails at startup with an error naming the key.

**Non-Goals:**
- Stripping on routers without AppSec, or when `bouncerEnabled` is false.
- Changing `pkg/wafhop`, ModSec forwarding, the sanitizer pattern, or generating an id when the header is absent.
- Making the trace header an AppSec connection setting.

## Decisions

1. **Namespace predicate in `pkg/configuration`.** `const AppsecHeaderPrefix = "X-Crowdsec-Appsec-"` and `func IsAppsecHeaderName(name string) bool` (length check, then `strings.EqualFold` on the prefix slice). `pkg/configuration` is the leaf both `pkg/appsec` and `pkg/bouncer` import, and the startup check needs the same predicate; a second copy of the prefix would be a second owner.
   - Alternative: the predicate in `pkg/appsec`. Rejected: `pkg/configuration` cannot import `pkg/appsec` (cycle), so the startup check would need its own copy.
2. **One strip helper in `pkg/appsec`.** `func DropClientAppsecHeaders(h http.Header)` collects the matching keys, then deletes them (collect-then-delete keeps the loop obvious under Yaegi). Matching is on the map key as stored, so a non-canonical key is caught.
   - `newAppsecForwardRequest` calls it on the outbound copy right after `CopyEndToEndHeaders` and before the plugin's Sets. This is the Client's contract for any `Query` caller and covers the `ProtoMajor = 0` Http-Version leak.
   - Alternative: a prefix option in `pkg/wafhop.CopyEndToEndHeaders`. Rejected (explore): ModSec has no control headers, 3 callers for 1 user, and the wafhop gotcha keeps pattern filters out of the shared inspection copy.
3. **Bouncer strips the inbound request on AppSec routers, first.** In `ServeHTTP`, right after the `bouncerEnabled` check: `if b.appsecLeg.subscribed { appsec.DropClientAppsecHeaders(httpReq.Header) }`. Before IP resolution, the trusted-client bypass, the fold, and every leg, so the outcome does not depend on runtime state, and the backend and ModSec see what AppSec saw. On the bouncer path the outbound filter of decision 2 then finds nothing; it stays because `Query` owns its own protocol guarantee and is unit-tested without the bouncer.
   - Alternative: strip only before `next`. Rejected: `next` has two call sites (trusted bypass and the end), and captcha or failure-action passthrough would need the same care; one step at the top is one place.
   - Alternative: strip on every router. Rejected: routers without AppSec have no AppSec protocol to protect, and it would change ModSec-only and LAPI-only routers for no gain.
4. **Startup check `validateAppsecHeaderNames` in `ValidateParams`.** Runs when `BouncerEnabled && (AppsecEnabled || strings.TrimSpace(AppsecInstanceName) != "")`: the same condition `plugin.go` `subscribes` evaluates after `appsec.Prepare` fills an owner's empty instance name. It checks `BouncerTraceHeadersCustomName`, `BouncerForwardedHeadersCustomName`, each `BouncerDecisionScopeHeaders` header, and each `BouncerActionRules[i].Headers` key with `IsAppsecHeaderName`. Error shape, matching the existing stems: `BouncerTraceHeadersCustomName: "X-Crowdsec-Appsec-Request-Id" is in the X-Crowdsec-Appsec- namespace, which a router with AppSec removes from every request`; `BouncerDecisionScopeHeaders: header for "Country" ...`; `BouncerActionRules: rule 0: headers: "X-Crowdsec-Appsec-Foo" ...`. Called after the existing action-rule compile.
   - Alternative: check in `bouncer.New` with `subscriptions.AppSec`. Rejected: `bouncer.New` runs after `openOwned` and `claimOwned`, so a failure there leaves published aliases; `ValidateParams` fails before any `Open`, like invalid action rules.
   - Alternative: check the trace header only. Rejected: the strip runs before IP resolution, the fold, and the scope lookup, so the three other settings would silently never see their header. Recorded as an assumed row on `explore.md` for the owner.
5. **`Policy.TransactionID string`.** Doc comment widens from "per-route fallback" to "per-request AppSec inputs the bouncer chooses"; `TransactionID` must already be sanitized, empty sends nothing. `Query` passes `pol.TransactionID` into `newAppsecForwardRequest` (new parameter on the unexported builder, 1 caller), which `Set`s `X-Crowdsec-Appsec-Transaction-Id` after the filter, only when non-empty. `identityFrom` untouched, so the leg identity does not change.
   - Alternative: a new `Query` parameter. Rejected (explore): signature change across the 69 literal lines' call sites where a field is additive.
   - Alternative: the trace value on `clientrequest.Request`. Rejected (explore): that type keeps per-router state off.
6. **One trace id helper on the Bouncer.** `func (b *Bouncer) traceID(req clientrequest.Request) string` in `pkg/bouncer/trustedtraceid.go`: `""` when `b.traceCustomHeader` is empty, else `trustedTraceID(req.Header.Get(b.traceCustomHeader))` (first value). The ban page keeps setting `TraceID` only when the setting is non-empty, from `b.traceID(req)`; `applyAppsecServeHTTP` builds `appsec.Policy{FailureAction: b.appsecFailureAction, TransactionID: b.traceID(req)}`. `trustedTraceID` stays unexported.
7. **Tests.**
   - `pkg/appsec` (through `Query` with the existing `forwardCaptureRoundTripper`): canonical and non-canonical client Transaction-Id dropped; `ProtoMajor = 0` client Http-Version dropped; `X-Crowdsec-Appsec-Foo` dropped while `X-Custom` is forwarded; client Ip/Host/Api-Key yield one plugin value each; policy id sent once and wins over a client value; empty policy id sends nothing. Table test of `DropClientAppsecHeaders`.
   - `pkg/bouncer`: `next` does not receive `X-Crowdsec-Appsec-Foo` (canonical and non-canonical key) on an AppSec router, also with a `bypassAppsec` rule, a trusted client, a gate skip with passthrough, and no published client with passthrough; a router without AppSec and a disabled bouncer keep it; valid trace forwarded, invalid and empty dropped, setting empty sends no Transaction-Id; an AppSec ban renders the same `TraceID` the AppSec request carried.
   - `pkg/configuration`: each of the four settings rejected on an AppSec router (by `appsecEnabled` and by `appsecInstanceName`), casing, accepted without AppSec, accepted outside the namespace; root package: `New` returns nil handler and the error.
   - Real e2e: new dynamic file `tests/e2e/real/config/dynamic/appsec-trace-id.yml` (router `PathPrefix(/trace-id-appsec)`, not nested under `/appsec`; service `whoami@docker`; AppSec on `crowdsec:7422`, `appsecUnhealthyBackOffPeriodSecs: "0"`, `lapiEnabled: "false"`, `bouncerTraceHeadersCustomName: X-Request-Id`, forwarded-header settings like the other AppSec routers). New context in `tests/e2e/real/appsec.Tests.ps1`: in one log window (`Get-LogSince` before the requests), a valid unique `X-Request-Id` → `request_uuid=<value>` appears in `crowdsec-test` (poll until present: the positive control); a unique client `X-Crowdsec-Appsec-Transaction-Id` and an invalid `X-Request-Id` (contains `/`) → no `request_uuid=` line with their unique token; a request carrying `X-Crowdsec-Appsec-Foo` and `X-Crowdsec-Appsec-Transaction-Id` → whoami echo contains `X-Request-Id` and no `X-Crowdsec-Appsec-` line (case-insensitive). The file sits in the `appsec` Pester domain; no partition change.

## Risks / Trade-offs

- [An operator relies on a client `X-Crowdsec-Appsec-*` header reaching the backend] → on a router with AppSec it no longer does; the card's Operators line and the README/configuration docs say so. Routers without AppSec are unchanged.
- [A client that can set the trace header picks `request_uuid`, and two requests with the same id share it] → the plugin cannot know who set the header; docs say it must be set by a trusted proxy or CDN. The sanitizer bounds the value (token, at most 200 characters).
- [CRS sampling below 100 hashes `UNIQUE_ID`, so whoever picks the id picks whether CRS inspects the request] → docs warning carries it; the CRS default (100) skips sampling.
- [A configuration that names a header in the namespace stops starting after upgrade] → intended: it could not work under the strip; the error names the key. Card Operators line.
- [ModSec on an AppSec router stops seeing client `X-Crowdsec-Appsec-*` headers] → same set as the backend, which is the point; ModSec-only routers unchanged.
- [The real e2e depends on CrowdSec debug logging] → the compose file sets `LEVEL_DEBUG: "true"`; the positive control in the same window fails the test if the log line format or level changes, instead of letting the negatives pass vacuously.

## Migration Plan

No data migration. Operators who name a header in the `X-Crowdsec-Appsec-` namespace in one of the four settings on an AppSec router rename it. Rollback is a revert of the plugin version.
