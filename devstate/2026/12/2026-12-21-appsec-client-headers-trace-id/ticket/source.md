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
