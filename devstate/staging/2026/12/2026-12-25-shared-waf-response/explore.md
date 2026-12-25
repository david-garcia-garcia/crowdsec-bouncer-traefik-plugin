# Explore

## Concepts

Units:

- `pkg/wafhop` — rules both WAF legs share for the request side (`body.go`, `header.go`). It never sees the client's `ResponseWriter`.
- `pkg/appsec/query.go` — `readCappedAppsecBody` (1 MiB), `drainResponse` (reads any leftover to the end), JSON envelope.
- `pkg/modsecurity/inspect.go` — `Inspect` returns the open sidecar response; `WriteBlock` copies it to the client; `closeSidecarBody` drains 256 KiB on 2xx and 5xx.
- `pkg/bouncer/bouncer_serve_waf.go` — answers both WAF legs share. The bouncer owns `rw`.
- `pkg/bouncer/bouncer_serve_appsec_verdict.go` — `handleAppsecResponseServeHTTP` relays the envelope's page.

```
WAF ──▶ leg reads whole, cap 1 MiB ──▶ WAF connection back in the pool ──▶ bouncer writes to the client
        wafhop (shared)                 wafhop (shared)                     bouncer_serve_waf.go (shared)
```

Call sites (roots searched: `pkg/`, `zzz_*`, `tests/`): `WriteBlock` 1 in product code and 1 test helper; `Inspect` 1 and its tests; `readCappedAppsecBody` 1; `appsec.drainResponse` 1; `closeSidecarBody` 2.

Reproduce, with Traefik v3.8.3 and the plugin under Yaegi, 1.1 MB block page:

- 140 HTTP/1.1 clients that send a request and stop reading: an unrelated request that CRS allows waits 8.3 s, until `modsecHttpTimeout` (10 s) frees the 128 connections.
- One client that reads slowly: 754 KB of 1152 KB arrive in 10.9 s, then the connection ends. No log line.

Measured on the reader side (Go 1.25 and yaegi v0.16.1, same result): a response cut in the middle is `io.ErrUnexpectedEOF`; the client's own `Timeout` in the middle of the body is `context.DeadlineExceeded` and not `context.Canceled`, so `wafhop.IsInboundCanceled` tells it apart from a client that left. A HEAD response has the page's `Content-Length` and an empty body.

Outside facts: in-tree and the probe above; no new research.

## Decisions

- Read side, shared in `pkg/wafhop/response.go`: `ReadResponseBody` (whole, under `ResponseBodyLimit`, 1 MiB) and `ReleaseResponse` (drain at most 256 KiB, then close). Both legs defer the release right after the call, so it always runs before the bouncer writes.
- `Inspect` returns `*modsecurity.Block` (status, headers, page in memory) in place of an open `*http.Response`.
- Write side, shared in `pkg/bouncer/bouncer_serve_waf.go`, because the bouncer owns `rw`: `setWAFHeaders` (no-store default, WAF headers replace ours, no hop-by-hop) and `writeWAFPage` (`Content-Length`, status, body, write-error log).
- Not shared, because the semantics differ: cookies and `Secure`, the `Content-Type` default and the status clamp (only AppSec has them); which side wins on the remediation header (AppSec relay: the plugin; ModSec block: the sidecar, by spec).
- A ModSec block whose page is over the cap or breaks in the middle stays a block and gets the plugin's ban page.
- `pkg/lapi` keeps its own `drainResponse`: it is not a WAF leg.
- Rejected: a shared JSON-or-page reader (AppSec's body carries the verdict, ModSec's status does); streaming with a separate connection budget (keeps the client in control of a WAF connection); a public cap setting (a block page is a few hundred bytes with stock CRS).

Live contract: `core_plugin_wafhop_shared-response` (new), `core_plugin_modsecurity_inspect` (changed).

## Open questions

- Q: What does ModSec answer when the block page is over the cap, or the sidecar fails in the middle of it?
  Rank: bounded asked — one call site (`serveModSec`), enumerated; requirement Desired lines 3 and 4
  Decision: assumed — the block stands and the visitor gets the plugin's ban page (`bouncerRemediationStatusCode`, reason `MODSEC`, header `a=ban,r=modsec`), with one debounced WARN. The failure action does not apply: the sidecar's status is the verdict, and the default `passthrough` would let a request through that CRS blocked.
  By: explore
- Q: Does a sidecar that fails in the middle of a block page count as a failure for the backoff gate?
  Rank: additive asked — new outcome on an existing branch; requirement Desired line 4
  Decision: assumed — no. The gate records that the sidecar gave a verdict, as it does when the headers arrive. A tripped gate skips CRS for everyone, so a page that cannot be delivered must not open it. A sidecar that is really down fails the next requests before their headers, and those count.
  By: explore
- Q: Is that consistent with AppSec, where a body read error is a failure and applies the failure action?
  Rank: additive asked — documentation of a difference; requirement Desired line 4
  Decision: resolved — the rule is the same (the failure action is for a WAF that gave no verdict) and the outcome differs because AppSec's verdict is in the body and ModSec's is in the status.
  By: explore
- Q: Which cap for ModSec?
  Rank: additive asked — one constant; requirement Desired line 1
  Decision: assumed — AppSec's 1 MiB, one constant for both legs, no setting.
  By: explore
- Q: Does AppSec's oversized handling have a defect?
  Rank: additive asked — requirement Desired last line
  Decision: resolved — one. An oversized 403 returns without a gate report, so a probe that gets one leaves the gate waiting until that probe's lease expires. The listener answered, so it now records success. What the client gets does not change.
  By: explore
- Q: What `Content-Length` does the client get?
  Rank: additive asked — requirement Desired line 6
  Decision: assumed — the page's length on every response that carries a body, also when the WAF sent it chunked. On HEAD and on 304 the WAF's own value is kept.
  By: explore
