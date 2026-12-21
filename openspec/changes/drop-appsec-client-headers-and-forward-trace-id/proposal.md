## Why

The AppSec forward copies every client header, so a client can send `X-Crowdsec-Appsec-Transaction-Id` and choose, or reuse, the id CrowdSec AppSec uses as its Coraza transaction id and as `request_uuid` in its logs and events. A client `X-Crowdsec-Appsec-Http-Version` also reaches AppSec when the inbound `ProtoMajor` is 0. Upstream origin: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/456 (commit `e9af3207`, "drop client X-Crowdsec-Appsec-* headers before querying AppSec"). The owner also wants the id the plugin already shows on the ban page (`bouncerTraceHeadersCustomName`) to be the AppSec `request_uuid`, so a support ticket, an access log line, and a CrowdSec AppSec log line can be matched on one value.

## What Changes

- A router that runs AppSec drops every client header whose name starts with `X-Crowdsec-Appsec-` (any casing) from the inbound request, on every request, before any check runs. Neither AppSec nor the backend receives such a header. Routers without AppSec are unchanged. Behaviour change for operators: on a router with AppSec, the backend stops receiving client headers in that namespace.
- `Query` never forwards a client header in that namespace, whoever calls it: the only `X-Crowdsec-Appsec-*` headers on the AppSec request are the ones the plugin sets.
- When `bouncerTraceHeadersCustomName` is set and the request's value passes the ban-page sanitizer (letters, digits, `_`, `.`, `:`, `-`, 1 to 200 characters), the plugin sends it as `X-Crowdsec-Appsec-Transaction-Id`. CrowdSec then uses it as `request_uuid`. Not set, empty, or invalid: no transaction id header, CrowdSec generates its UUID. The ban page `{{ .TraceID }}` and the AppSec transaction id come from one value.
- Startup rejects, on a router that runs AppSec, a request-header setting that names a header in that namespace (`bouncerTraceHeadersCustomName`, `bouncerForwardedHeadersCustomName`, a `bouncerDecisionScopeHeaders` header, a `bouncerActionRules` `headers` key): the router strips those headers before it reads them.
- README feature bullet and docs (`docs/configuration.md`, `docs/how-to/request-id-on-ban-page.md`) describe the namespace drop and the correlation, with the warning that the trace header must be set by a trusted proxy or CDN.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_appsec_client`: ADDED "Query forwards no client AppSec control header" and "Query sends the policy transaction id"; MODIFIED "Forward path strips hop-by-hop headers" (end-to-end headers are copied except that namespace) and "Query forwards client HTTP version" (the sentence "Other `X-Crowdsec-Appsec-*` headers SHALL remain unchanged" is restated).
- `core_plugin_middleware_bouncer`: ADDED "A router with AppSec drops client AppSec control headers from every request" and "Ban page and AppSec share one trace id".
- `core_plugin_middleware_config-validation`: ADDED "Request-header settings stay outside the AppSec namespace on a router with AppSec".

## Impact

- Code: `pkg/appsec/query.go` (filter, `Policy` field, transaction id header), `pkg/configuration/configuration.go` (namespace predicate, startup check), `pkg/bouncer/bouncer.go` (strip in `ServeHTTP`), `pkg/bouncer/trustedtraceid.go` (one trace id helper), `pkg/bouncer/bouncer_serve_appsec.go`, `pkg/bouncer/bouncer_serve_remediation.go`. `pkg/wafhop` and `pkg/modsecurity` unchanged. AppSec leg identity unchanged: changing `bouncerTraceHeadersCustomName` never opens a new AppSec connection.
- Tests: unit tests in `pkg/appsec`, `pkg/bouncer`, `pkg/configuration`; one new real e2e router (`tests/e2e/real/config/dynamic/appsec-trace-id.yml`) and a Pester context in `tests/e2e/real/appsec.Tests.ps1`.
- Docs: `README.md`, `docs/configuration.md`, `docs/how-to/request-id-on-ban-page.md`; devdocs `core_plugin_appsec.md`, `core_plugin_middleware_ban-page.md`, `core_plugin_middleware_config-validation.md`.
- Operators: on a router with AppSec, the backend no longer receives client `X-Crowdsec-Appsec-*` headers, and a configuration that names such a header in one of the four settings above fails at startup. The card's Operators line carries both. ModSec on an AppSec router sees the stripped request, like the backend.
