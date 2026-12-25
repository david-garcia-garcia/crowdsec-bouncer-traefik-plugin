# Requirement
IssueKey: 2026-12-25-shared-waf-response

## Problem
ModSec sends its block page to the client while the sidecar connection is open, so the client's reading speed decides how long that connection is held. With a large block page, stalled clients use up `modsecMaxConnections`, and slow clients get a truncated page. AppSec already reads the whole response under a cap first. The two legs follow different rules for the same job.

Measured on Traefik v3.8.3 with a 1.1 MB block page: 140 stalled clients made an unrelated request wait 8.3 s; a slow reader received 754 KB of 1152 KB, with no log line.

## Current (code)
- ModSec returns the open sidecar response for a 3xx or 4xx: `pkg/modsecurity/inspect.go` `Inspect`.
- ModSec copies it to the client, then closes it, and ignores the copy error: `pkg/modsecurity/inspect.go` `WriteBlock`.
- The only caller sets the header and metrics, then calls it: `pkg/bouncer/bouncer_serve_modsec.go` `serveModSec`.
- The gate records success when the sidecar's response headers arrive: `pkg/modsecurity/inspect.go` `Inspect`.
- AppSec reads at most 1 MiB; over it, a 200 allows and a 403 is an error: `pkg/appsec/query.go` `readCappedAppsecBody`.
- An AppSec body read error records a gate failure and applies the failure action: `pkg/appsec/query.go` `Query`.
- AppSec relays the envelope's page after its connection is free: `pkg/bouncer/bouncer_serve_appsec_verdict.go` `handleAppsecResponseServeHTTP`.
- Shared header rules: `pkg/wafhop/header.go`.

## Desired
- Change name: `read-waf-response-before-relay`.
- Both legs are symmetric: each reads the WAF response whole, under a cap, releases the WAF connection, and only then writes to the client.
- Shared code is optional: only what reads naturally as one thing. The rest may stay as two parallel paths of the same shape.
- A ModSec block over the cap stays a block, and what the visitor gets is documented.
- A sidecar that fails in the middle of the body is handled before anything is sent to the client, consistently with AppSec.
- A client that left is not a WAF failure.
- A normal ModSec block keeps its status, headers and page, for HEAD and redirects too, with a correct `Content-Length`.
- AppSec's cap and oversized rules stay.

## Affected
- `pkg/wafhop`, `pkg/modsecurity`, `pkg/appsec`, `pkg/bouncer`
- `docs/modsecurity.md`, `docs/failure-modes.md`
- Specs `core_plugin_modsecurity_inspect`, `core_plugin_wafhop_shared-request`

## Out of scope
- Write deadlines or flushes on the plugin's own responses.
- The AppSec call on the inbound request context (PR #285) and the ban reason of a downgraded failure captcha (PR #286).
- A new public setting.

## Unknowns
- Which cap fits ModSec pages.
- What a truncated sidecar body looks like to the reader, under Yaegi too.
- How a HEAD block and a 304 carry `Content-Length` today.

## Tensions
- The ask proposes the plugin's ban page over the cap; `docs/modsecurity.md` says the visitor gets the sidecar's response for every 3xx or 4xx.
