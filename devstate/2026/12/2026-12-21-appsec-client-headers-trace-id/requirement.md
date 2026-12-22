# Requirement
IssueKey: 2026-12-21-appsec-client-headers-trace-id

Source: owner spec (`ticket/source.md`), copied in full below. Upstream origin: [maxlerebourg/crowdsec-bouncer-traefik-plugin#456](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/456) (commit e9af3207, "drop client X-Crowdsec-Appsec-* headers before querying AppSec").

---

# Drop client X-Crowdsec-Appsec-* headers and correlate AppSec logs with the trace header

## Upstream origin
- Upstream PR: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/456 (commit e9af3207, "drop client X-Crowdsec-Appsec-* headers before querying AppSec")
- The delivery card MUST cite it.

## Problem (verified 2026-12-20)
`pkg/appsec/query.go` newAppsecForwardRequest copies every client header with `wafhop.CopyEndToEndHeaders` (Add), then Sets Api-Key, Ip, Verb, Host, Uri, User-Agent (those six cannot be spoofed). `X-Crowdsec-Appsec-Transaction-Id` is not overwritten: CrowdSec v1.8.2/v1.8.3 (`pkg/appsec/request.go:591-593`) uses it, when present, as the Coraza transaction id and the `request_uuid` of its AppSec logs and events. A client can choose that id or reuse another request's. `X-Crowdsec-Appsec-Http-Version` is only set when ProtoMajor > 0. ModSec forwards transparently and has no control headers (not affected).

## Owner decision (2026-12-20)
1. Drop every client header in the `X-Crowdsec-Appsec-` namespace (compare the canonical key, any casing) before querying AppSec.
2. NEW: when `bouncerTraceHeadersCustomName` is configured and that request header's value passes the existing sanitizer `trustedTraceID` (`pkg/bouncer/trustedtraceid.go`, `^[A-Za-z0-9_.:-]{1,200}$`), send it as `X-Crowdsec-Appsec-Transaction-Id`, so the id shown on the ban page (`{{ .TraceID }}`) and in access logs matches CrowdSec's AppSec `request_uuid`. Not configured / empty / invalid -> send nothing (CrowdSec generates its UUID).
3. Owner requirement: DOCUMENT IT WELL IN THE README (feature bullet: ban-page/access-log request id equals AppSec request_uuid), plus `bouncerTraceHeadersCustomName` in `docs/configuration.md` and the how-to `docs/how-to/request-id-on-ban-page.md`. Include the warning: the header must be set by a trusted proxy/CDN; if clients can send it, they pick the request_uuid and two requests with the same id share it.

## Tests
Filtering (Transaction-Id, non-canonical key, ProtoMajor = 0 case), forwarding of a valid trace value, dropping of invalid and empty values; trace header not configured -> no Transaction-Id.

## Out of scope
Other review items.

---

## Current (code)
- Client headers copied to the AppSec request: `pkg/appsec/query.go` `newAppsecForwardRequest` calls `wafhop.CopyEndToEndHeaders(appsecReq.Header, req.Header, "Content-Length")`; nothing filters the `X-Crowdsec-Appsec-` prefix.
- Copy helper: `pkg/wafhop/header.go` `CopyEndToEndHeaders` skips hop-by-hop headers and exact names in `omit` (`strings.EqualFold`); it has no prefix filter and `Add`s values, so a client value survives unless a later `Set` replaces it.
- Headers the plugin overwrites: `pkg/appsec/query.go` Sets `X-Crowdsec-Appsec-Api-Key`, `-Ip`, `-Verb`, `-Host`, `-Uri`, `-User-Agent`; `-Http-Version` only when `req.ProtoMajor > 0`.
- `X-Crowdsec-Appsec-Transaction-Id`: not found in this tree (never set or removed by the plugin).
- Trace sanitizer: `pkg/bouncer/trustedtraceid.go` `trustedTraceID` (unexported, package `bouncer`).
- Trace header use today: `pkg/bouncer/bouncer_serve_remediation.go` reads `b.traceCustomHeader` only to fill `{{ .TraceID }}` on the ban page.
- Trace setting wiring: `pkg/configuration/configuration.go` `BouncerTraceHeadersCustomName` -> `pkg/bouncer/bouncer.go` `traceCustomHeader`.
- AppSec call site: `pkg/bouncer/bouncer_serve_appsec.go` `appsecClient.Query(req, appsec.Policy{FailureAction: ...}, ...)`; `appsec.Policy` (`pkg/appsec/query.go`) carries only `FailureAction`.
- Per-router vs connection settings: `docs/how-it-works.md` lists `bouncerTraceHeadersCustomName` as a per-router setting; the AppSec connection is shared across routers.
- ModSec forwarding: not affected per the spec; no control headers path to cite (not found).
- README feature bullet for the trace id: not found (`README.md` has no `TraceID` / `request_uuid` mention).
- `docs/configuration.md` `bouncerTraceHeadersCustomName`: present, describes only the ban page.
- `docs/how-to/request-id-on-ban-page.md`: present, describes only the ban page and the sanitizer.
- Unit tests for the AppSec forward request: `pkg/appsec/zzz_query_test.go` (existing file; no Transaction-Id coverage found).
- Real e2e AppSec suite: `tests/e2e/real/appsec.Tests.ps1` (no Transaction-Id coverage found).

## Affected
- `pkg/appsec/query.go` (filter, Transaction-Id header, possibly `Policy`)
- `pkg/wafhop/header.go` (only if the prefix filter lands in the copy helper)
- `pkg/bouncer/bouncer_serve_appsec.go`, `pkg/bouncer/trustedtraceid.go` (passing the sanitized trace value)
- `pkg/appsec/zzz_query_test.go` (or a new test file in `pkg/appsec`)
- `README.md`, `docs/configuration.md`, `docs/how-to/request-id-on-ban-page.md`

## Out of scope (inferred, not taken)
- Any other item of the upstream review (spec says so).
- Changing ModSec forwarding.
- Changing the sanitizer pattern or the ban-page `{{ .TraceID }}` behavior.
- Generating a trace id when the header is absent.
- Turning the trace header into an AppSec connection setting.

## Unknowns
- CrowdSec behavior: that v1.8.2/v1.8.3 `pkg/appsec/request.go` reads `X-Crowdsec-Appsec-Transaction-Id` as the Coraza transaction id and `request_uuid`, and whether it validates or length-limits the value. External claim; explore re-verifies against the CrowdSec source of the versions used in e2e.
- Whether CrowdSec reads any other client-steerable `X-Crowdsec-Appsec-*` header beyond those listed (dropping the whole prefix covers it; explore confirms nothing legitimate is lost).
- Where the sanitizer should live so `pkg/appsec` and `pkg/bouncer` share one implementation (export, move, or pass the sanitized value in from the bouncer).
- How the per-router trace value reaches the shared AppSec client (per-request field such as `Policy` vs request header lookup inside `pkg/appsec`), without making it a connection setting.
- Where the prefix filter belongs: inside `newAppsecForwardRequest`, or as a prefix option in `pkg/wafhop` (shared with ModSec, which the spec says is not affected).
- Whether a real e2e can observe the `request_uuid` in CrowdSec AppSec events/alerts to prove the correlation end to end.
- Edge case: `bouncerTraceHeadersCustomName` itself set to a name in the `X-Crowdsec-Appsec-` namespace.
- How "access logs" show the id: the plugin does not write access logs; the id appears in Traefik access logs only when the operator logs that header.

## Tensions
- Spec point 1 removes a client-chosen transaction id; spec point 2 re-admits a header value as the transaction id. The owner resolves this by requiring the header to come from a trusted proxy/CDN and documenting the risk (spec point 3). Code cannot enforce the trust; only docs carry it.
- Upstream #456 drops the headers only; the trace-id forwarding (point 2) is a fork-only addition marked NEW by the owner.
- `bouncerTraceHeadersCustomName` is a per-router setting (`docs/how-it-works.md`) while the AppSec client is a shared leg: the value must travel per request, and changing it must not open a new AppSec connection.
- Spec says "compare the canonical key, any casing"; `http.Header` keys from Traefik are canonical, but the test list asks for a non-canonical key, so the filter must match case-insensitively, not by canonical-map lookup only.
