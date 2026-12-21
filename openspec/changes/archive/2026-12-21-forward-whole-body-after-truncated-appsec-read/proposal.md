# Proposal

## Why

When AppSec truncates a request body at `appsecBodyLimit`, the rest of the body is still the unread client body when the bouncer calls `next`. On HTTP/1.x, once the origin starts its response while it still reads the request body (echo, streaming endpoints), Go's server discards up to 256 KiB + 1 of the unread client body, so the origin silently gets a truncated body. Reproduced in a Go probe and on a real Traefik v3.7.19 (`knowledge/research/std_go_net-http_full-duplex/`). The live specs already promise that origin reads every client byte; this change makes that hold end to end. Upstream origin: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/467 and https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/466.

## What Changes

- `pkg/wafhop` reports whether `req.Body` is a replay that still ends in the unread client body. The state stays private to the package. The package never sees `rw`.
- `Bouncer.ServeHTTP` enables full duplex on the response (`http.NewResponseController(rw).EnableFullDuplex()`) right before `next`, only when the body is still such a replay after AppSec and ModSec. An error is a debug log line, and `next` still runs.
- A body the legs buffered whole (under or at the AppSec limit, or read to the end by ModSec) does not switch the response to full duplex.
- New permanent unit test through `New` and `ServeHTTP`: HTTP/1.1 front, `httputil.ReverseProxy`, a streaming echo origin, `Content-Length` sizes limit/2, limit, limit + 100 KiB and 3x limit, a chunked case, and AppSec truncation followed by a ModSec read of the rest.
- New real Pester e2e case: a Python streaming echo service and an AppSec router with a small `appsecBodyLimit`, posting limit + 100 KiB with `Content-Length` and chunked, and checking a byte-exact echo behind Traefik.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_wafhop_shared-request`: Requirement "ReadBody buffers under the leg's limit and restores the body" states the full-duplex forward when the body still ends in the unread client body at `next`, the debug log when that is not possible, and no full duplex for a body buffered whole. New scenarios cover each case.
- `core_plugin_appsec_client`: Requirement "Non-positive body limit is the default cap" states that a body over the limit reaches origin whole also when origin answers while it reads, and points to the wafhop requirement.

## Impact

- Code: `pkg/wafhop/body.go` (new exported predicate), `pkg/bouncer/bouncer.go` (call before `next` after the legs), `pkg/bouncer/bouncer_serve_waf.go` (the full-duplex helper and its debug log).
- Tests: `pkg/wafhop` unit tests for the predicate, a new root `zzz_` test that runs natively and under Yaegi, and a new real e2e (`tests/e2e/real/`: compose service, dynamic router file, Pester file, `PesterDomains.ps1` entry).
- Docs: `knowledge/devdocs/core_plugin_wafhop_shared-request.md` (how to use the predicate, and who enables full duplex).
- No config key, default, or dependency changes. HTTP/2 is unchanged (the call is a no-op there). HTTP/3 is not measured. If the writer cannot enable full duplex, the bouncer logs at debug and forwards as today.
- Out of scope: truncation by Traefik alone when no leg read the body (trusted clients, disabled bouncer, bypassed legs); ModSec over its limit (answers 413); `appsecBodyLimit` defaults.
