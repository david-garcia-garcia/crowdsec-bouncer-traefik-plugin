# Tasks

## 1. Namespace predicate and startup check

- [ ] 1.1 `pkg/configuration/configuration.go`: add `AppsecHeaderPrefix` and `IsAppsecHeaderName` (design decision 1). Verify: `go build ./...`.
- [ ] 1.2 `pkg/configuration/configuration.go`: add `validateAppsecHeaderNames` and call it from `ValidateParams` after the action-rule compile (design decision 4): trace header, forwarded header, each decision-scope header, each action-rule `headers` key, only when `BouncerEnabled && (AppsecEnabled || AppsecInstanceName set)`; errors name the key with the existing stems. Verify: new tests in `pkg/configuration` (table: each setting rejected by `appsecEnabled` and by `appsecInstanceName`, lower-case name rejected, accepted without AppSec, `X-Request-Id` accepted, `IsAppsecHeaderName` cases) pass with `go test ./pkg/configuration/`; a root-package test shows `New` returns a nil handler and the error naming `BouncerTraceHeadersCustomName` without opening a leg (`go test -run <name> .`).
- [ ] 1.3 Devdocs `knowledge/devdocs/core_plugin_middleware_config-validation.md`: the namespace rule, its condition, and the four keys. Present tense. Verify: the packet names all four keys and the AppSec condition.

## 2. AppSec Client: filter and transaction id

- [ ] 2.1 `pkg/appsec/query.go`: add `DropClientAppsecHeaders` (design decision 2) and call it in `newAppsecForwardRequest` after `CopyEndToEndHeaders`, before the Sets. Verify: `go build ./...`.
- [ ] 2.2 `pkg/appsec/query.go`: add `Policy.TransactionID`, widen the `Policy` doc comment, pass it from `Query` into `newAppsecForwardRequest`, Set `X-Crowdsec-Appsec-Transaction-Id` after the filter only when non-empty (design decision 5). Add the constant next to the other AppSec header constants. Verify: `go build ./...` and `git diff pkg/appsec/session.go` is empty (identity untouched).
- [ ] 2.3 `pkg/appsec/zzz_query_test.go`: cases from design decision 7 (canonical and non-canonical client Transaction-Id dropped; `ProtoMajor = 0` client Http-Version dropped; `X-Crowdsec-Appsec-Foo` dropped and `X-Custom` forwarded; client Ip/Host/Api-Key give one plugin value each; policy id sent once and wins over a client value; empty policy id sends nothing) plus a table test of `DropClientAppsecHeaders`. Verify: `go test ./pkg/appsec/` and a mutation check (remove the helper call → the drop cases fail; Set the id unconditionally → the empty-id case fails).
- [ ] 2.4 Devdocs `knowledge/devdocs/core_plugin_appsec.md`: forward-copy bullet (namespace dropped from the copy, only plugin-set headers remain, Transaction-Id from `Policy.TransactionID`), pattern snippet with the new field, gotcha on why the predicate lives in `pkg/configuration`. Present tense. Verify: the bullet names the namespace rule and the transaction id source.

## 3. Bouncer: inbound strip and shared trace id

- [ ] 3.1 `pkg/bouncer/bouncer.go` `ServeHTTP`: strip with `appsec.DropClientAppsecHeaders(httpReq.Header)` right after the `bouncerEnabled` check when `b.appsecLeg.subscribed` (design decision 3). Verify: `go build ./...`.
- [ ] 3.2 `pkg/bouncer/trustedtraceid.go`: add `(*Bouncer).traceID`; use it in `handleBanStatusServeHTTP` and in `applyAppsecServeHTTP` (`TransactionID: b.traceID(req)`) (design decision 6). Verify: `grep -n "trustedTraceID(" pkg/bouncer/*.go` shows only the helper and its tests as callers.
- [ ] 3.3 `pkg/bouncer` tests (new `zzz_appsec_control_headers_test.go` or the nearest existing file): `next` does not receive `X-Crowdsec-Appsec-Foo` (canonical and non-canonical key) on an AppSec router, also with a `bypassAppsec` rule, a trusted client, a gate skip with passthrough, and no published client with passthrough; router without AppSec and disabled bouncer keep it; valid trace forwarded as Transaction-Id, invalid and empty dropped, setting empty sends none; an AppSec ban renders the `TraceID` the AppSec request carried. Verify: `go test ./pkg/bouncer/` and a mutation check (remove the strip → backend cases fail; pass `""` as TransactionID → forwarding cases fail).
- [ ] 3.4 Devdocs `knowledge/devdocs/core_plugin_middleware_ban-page.md` (trace id from `traceID`, shared with AppSec) and `knowledge/devdocs/core_plugin_appsec.md` (inbound strip on AppSec routers, its position in `ServeHTTP`). Present tense. Verify: both packets name the helper and the strip position.

## 4. Operator docs

- [ ] 4.1 `README.md`: feature bullet: the ban-page / access-log request id is the AppSec `request_uuid` when `bouncerTraceHeadersCustomName` is set (link to the how-to); on a router with AppSec, client `X-Crowdsec-Appsec-*` headers reach neither AppSec nor the backend. Verify: bullet present, present tense, links resolve.
- [ ] 4.2 `docs/configuration.md`: `bouncerTraceHeadersCustomName` entry (also sent to AppSec as the transaction id; must not be in the namespace on an AppSec router), the `### AppSec` intro (client headers in the namespace are removed from every request on a router with AppSec, before the backend), and the same rule on `bouncerForwardedHeadersCustomName`, `bouncerDecisionScopeHeaders`, `bouncerActionRules`. Verify: each entry names the rule; no history wording (`grep -nE "no longer|is gone|was " docs/configuration.md` shows nothing this change added).
- [ ] 4.3 `docs/how-to/request-id-on-ban-page.md`: correlation section (same id on the ban page, in Traefik access logs when the header is listed in `accessLog.fields.headers`, and as CrowdSec AppSec `request_uuid`), and the warning: set the header at a trusted proxy or CDN; a client that can send it picks `request_uuid`; two requests with the same id share it; with CRS sampling below 100 the id also decides whether CRS inspects the request. Verify: all four warning points present.

## 5. Real e2e

- [ ] 5.1 `tests/e2e/real/config/dynamic/appsec-trace-id.yml` and a new context in `tests/e2e/real/appsec.Tests.ps1` (design decision 7): positive `request_uuid=<value>` poll, negatives (client Transaction-Id, invalid trace value) checked in the same log window, whoami echo has `X-Request-Id` and no `X-Crowdsec-Appsec-` header. Verify: check port 8080 and subnet 172.28.0.0/16 are free, then `pwsh -File tests/e2e/real/Test-Integration.ps1 -HttpTimeoutSeconds 60 -SkipDockerCleanup -TestPath tests/e2e/real/appsec.Tests.ps1` green, then `docker compose -f tests/e2e/real/config/docker-compose.test.yml -p crowdsec-bouncer-e2e down -v --remove-orphans`; a mutation run (trace forwarding disabled) makes the positive case fail.
- [ ] 5.2 Run the rest of the `appsec` domain and the `modsec` domain once on the final code (one stack at a time), since every AppSec router now strips. Verify: green; stack torn down after each run.

## 6. Integration checks

- [ ] 6.1 `go test ./...`, `go vet ./...`, `golangci-lint run` if available; Yaegi job via CI. Verify: all pass.
- [ ] 6.2 CI on the PR: mock e2e and the four Pester domains green.
