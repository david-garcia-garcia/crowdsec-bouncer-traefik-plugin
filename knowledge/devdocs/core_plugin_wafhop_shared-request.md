# WAF-leg shared request rules

## Language

**WAF leg**:
A leg that copies the inbound request to an inspecting backend: AppSec (CrowdSec AppSec listener) or ModSec (CRS sidecar).
_Avoid_: putting LAPI or captcha under this name

**Body read deadline**:
The total time one WAF leg waits to receive a body of unknown length (`ContentLength < 0`: HTTP/1.1 chunked, HTTP/2 or HTTP/3 without the header) up to its body limit: `appsecBodyReadTimeout` or `modsecBodyReadTimeout`, default `30s`. Counted from the start of that leg's read, not an idle timeout. Expiry is `wafhop.ErrBodyReadTimeout`. Not a WAF failure and not the failure action.
_Avoid_: unreadable body, streaming drop, idle timeout, a per-leg private timer

**Unread client body**:
The part of the inbound request body no WAF leg has read. After an AppSec `TruncateAtLimit` read over the limit, `req.Body` replays the buffered bytes and then streams it to whoever reads next; `wafhop.ReplayHasUnreadClientBody` reports that state. Origin still receives it whole.
_Avoid_: truncated body, incomplete body, the rest of the buffer

## Overview

`pkg/wafhop` is the one place for the request-side business the WAF legs share. Settings stay per leg: AppSec passes `appsecBodyLimit` with `TruncateAtLimit` and `appsecBodyReadTimeout`, ModSec passes `modsecBodyLimit` with `RejectOverLimit` and `modsecBodyReadTimeout`, and each leg applies its own failure action (`bouncerAppsecFailureAction`, `bouncerModsecFailureAction`) to WAF failures only and, on a gate skip, its own backoff action (`bouncerAppsecBackOffAction`, `bouncerModsecBackOffAction`). Spec: `core_plugin_wafhop_shared-request`.

## How to use

- Check `wafhop.HasBody`, then read. There is no length or HTTP-version check: a body without `Content-Length` is read and inspected like one with it, on every method the leg forwards. A body never selects the failure action or the backoff action.
- Buffer with `wafhop.ReadBody(req, limit, mode, ctrl, timeout)`. `limit` is the leg's effective limit and must be at least 1 (no uncapped mode). `ctrl` is `http.NewResponseController(rw)`, built by the bouncer (the only owner of `rw`) and passed through `Query` / `Inspect`; tests pass `nil`. `timeout` is the leg's body read deadline. It restores `req.Body` for `next`. Do not wrap `req.Body` yourself, and do not add a buffer pool: a whole body buffered by AppSec is reused by ModSec with no second copy and no timer.
- After a `TruncateAtLimit` read over the limit, `req.Body` is the buffered bytes followed by the unread client body. `wafhop.ReplayHasUnreadClientBody(req)` reports exactly that state, and is false for a body the legs buffered whole (also after ModSec read the rest of a truncated body). Right before the last `next`, after `serveModSec`, `Bouncer.ServeHTTP` calls `enableFullDuplexForUnreadClientBody` (`pkg/bouncer/bouncer_serve_waf.go`): when the predicate holds, it calls `http.NewResponseController(rw).EnableFullDuplex()`, so the HTTP/1 server does not discard the unread body once origin starts its response while it still reads. An error (a writer without full duplex) is a debug line `ServeHTTP:enableFullDuplex`, and `next` still runs. Only the bouncer, the owner of `rw`, makes that call; this package never sees `rw`.
- Return `wafhop.ErrBodyReadTimeout` / `wafhop.ErrServerReadTimeout` / `wafhop.ErrClientDisconnected` / `wafhop.ErrClientBodyRead` unwritten to the bouncer, before admission (no gate ticket, no Record). `handleBodyReadTimeoutServeHTTP` (400, `a=error,r=body-read-timeout`, debounced WARN per leg naming its timeout key and bypass action), `handleServerReadTimeoutServeHTTP` (`a=error,r=server-read-timeout`; 499 on HTTP/1.1, 400 on HTTP/2), `handleClientDisconnectedServeHTTP` (499), and `handleClientBodyReadServeHTTP` (400) (`pkg/bouncer/bouncer_serve_waf.go`) answer them for every leg, whatever the failure action or backoff action. `wafhop.ErrBodyTooLarge` (`modsecurity.ErrBodyTooLarge`) also comes back unwritten; `serveModSec` answers 413. Every one of these answers goes through `writeNoStoreError`, so they carry `Cache-Control: no-cache, no-store`.
- Build the WAF request with `http.NewRequest`, not on the inbound context, and send it with the leg's `wafhop.Queue.Do(inbound, client, wafReq)` on every leg. The queue is opt-in per leg (`appsecQueueEnabled`, `modsecQueueEnabled`, default `false`); off, `NewQueue` returns nil and calls wait in the `http.Transport`. Keep it off by default: under Yaegi v1 its `select` can put a call in another WAF's queue, and that call hangs forever. On, it has one place per connection. A client that leaves while its call waits for a place takes the call out of the line, so the WAF never gets it. Do not cut a call that was sent, and do not put the inbound context on it: over HTTP/1.1 that closes the connection and holds a local port in `TIME_WAIT`. A cancel tied to the transport's own connection wait (`httptrace` `GotConn`) still cut about 1,000 connections per second under load. Pass `ticket.QueueContext(req.Context())` as `inbound`: it keeps the probe in line when its client leaves, because a dropped probe reports nothing, and the leg stays in backoff for one more period.
- Around the WAF call, classify a cancel with `wafhop.IsInboundCanceled`, not `IsClientGone`: the WAF client's `Client.Timeout` is `context.DeadlineExceeded` and is a WAF failure.
- Build the WAF copy with `wafhop.CopyEndToEndHeaders(dst, req.Header, "Content-Length")`. Use `wafhop.IsHopByHopHeader` when relaying WAF headers to the client.
- Record gate outcomes with `admission.Gate.Record`, which logs a failed Report.

## Key files

- `pkg/wafhop/body.go`
- `pkg/wafhop/header.go`
- `pkg/appsec/query.go` (`newAppsecBodyRequest`)
- `pkg/modsecurity/inspect.go` (`Inspect`)
- `pkg/bouncer/bouncer_serve_waf.go`
- `zzz_servehttp_body_read_bound_test.go` (`TestServeHTTP_BodyReadBound`)
- `zzz_servehttp_appsec_full_duplex_test.go` (`TestServeHTTP_AppsecFullDuplex`)

## Gotchas

- Do not strip names the client lists in `Connection`, and do not turn the hop-by-hop list into a pattern (`Proxy-*`): both let a client hide a header from the WAF.
- `ReadBody` reads `limit + 1` bytes to tell "exactly at the limit" from "over it". A non-positive `limit` is a caller bug: resolve the leg default first (`configuration.EffectiveAppsecBodyLimit`; ModSec validates `>= 1`). Do not pass 0 into `io.LimitReader` (`N <= 0` is immediate EOF).
- Classify the deadline before the disconnect: on HTTP/1.1 `SetReadDeadline` also cancels the request context, which `IsClientGone` would read as a client that left. `bufferBody` reports `timedOut` from `!timer.Stop()` and `ReadBody` checks it first.
- The deadline only cuts. The timer callback (`cutBodyRead`) sets the connection read deadline to now, or closes the body when `ctrl` is nil or `SetReadDeadline` fails (that cuts HTTP/2 only). The success path never touches the read deadline, so Traefik's `readTimeout` still bounds the rest of an oversize body. A body with a declared `Content-Length` starts no timer.
- Keep `ctrl` the concrete `*http.ResponseController`. Under Yaegi an interface holding it panics in the `time.AfterFunc` callback (`pkg/wafhop/zzz_yaegi_body_read_deadline_test.go`). No `select` and no goroutine of our own on this path.
- One request reads at most the largest leg limit plus one byte, also with every limit omitted and with `appsecBodyLimit` `0` or negative. `TestServeHTTP_BodyReadBound` proves it through `New` + `ServeHTTP` with a lazily generated 2 GiB body; keep it green when a leg or a limit default changes.
- Assert `req.Body` to `*bufferedBody` only through `bufferedReplay` (`pkg/wafhop/body.go`), which checks `HasBody` first. Under Yaegi v0.16.1 the comma-ok assertion of `http.NoBody` (every bodyless GET) to `*bufferedBody` panics with `reflect: Field index out of bounds` instead of reporting false (`pkg/wafhop/zzz_yaegi_replay_unread_client_body_test.go`). Do not swap it for a type switch: Yaegi misses the interpreted pointer case there.
- `TestServeHTTP_AppsecFullDuplex` needs an origin that enables full duplex itself: otherwise the origin's own Go server drops part of a chunked body the proxy sends it, with or without the plugin. The rows just over the AppSec limit (limit + 100 KiB, `Content-Length` and chunked) are the ones that prove the call in every setup. A body far over the limit with `Content-Length` behind a request clone (as in Traefik) still has 256 KiB or more unread when the response starts, so the server keeps it, closes the connection after the reply, and the body arrives whole even without the call; in the test the front server hands the plugin its own request, so that row also fails without the call. The real e2e therefore sends limit + 100 KiB.
- A reused body still goes through this leg's limit: AppSec may buffer 10 MiB whole and ModSec must still answer 413 over 8 MiB.
- There is no method list for bodies. ModSec forwards any readable body to the sidecar and CRS decides (rules 920170/920171 block a body on GET/HEAD). Do not add a deny-verbs check to a leg or to this package.
