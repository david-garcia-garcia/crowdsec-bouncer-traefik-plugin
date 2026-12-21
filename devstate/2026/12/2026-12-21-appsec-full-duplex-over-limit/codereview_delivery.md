# Delivery

## Motivation

AppSec inspects only the first `appsecBodyLimit` bytes of a request body (10 MiB by default, also for `0` or a negative value). When a body is longer, the plugin sends AppSec those first bytes and hands the backend a replay: the buffered bytes, then the rest still unread from the client connection.

On HTTP/1.x, Go's server (Traefik's front server) has a rule for a request body that is still unread when the response starts: unless the handler enabled full duplex, it reads and throws away up to 256 KiB + 1 of that body, or for a large declared length closes the connection after the reply. So a backend that starts answering while it still reads the upload (an echo, a streaming upload endpoint) got a silently truncated body whenever the body exceeded `appsecBodyLimit`. Reproduced with a 1 MiB limit: 10 of 10 requests of 1 MiB + 100 KiB lost bytes in a Go probe, and the same loss showed behind a real Traefik v3.7.19 with a Go and a Python streaming echo backend, for `Content-Length` bodies just over the limit and for every over-limit chunked body. The live specs already promised that origin reads every client byte; that held for a backend that reads the whole body before it answers, not for one that answers while it reads. No error or log line showed the loss.

Upstream reported the same problem in https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/466 and fixed it in https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/467, which enables full duplex before next whenever AppSec ran with a positive limit. This fork already serves a body at or under the limit from its own buffer, so only the over-limit case was broken here.

Priority: P2 — end users lose upload bytes silently, limited to HTTP/1.x bodies over `appsecBodyLimit` sent to backends that answer while they read.

## Implementation

`pkg/wafhop` gains a read-only predicate, `ReplayHasUnreadClientBody(req)`, that is true only when `req.Body` is a replay whose rest is still the unread client body (AppSec truncated it and no later leg read the rest). The replay state stays private to the package, and every assertion of a request body to the replay type now goes through one helper that checks `HasBody` first, because Yaegi v0.16.1 panics when it asserts `http.NoBody` to an interpreted pointer type.

`Bouncer.ServeHTTP`, the only owner of the response writer, asks the predicate right before the final `next` (after AppSec and ModSec) and only then calls `http.NewResponseController(rw).EnableFullDuplex()`. Unlike upstream, the call is limited to an incomplete replay: a body at or under the limit, or one ModSec then read to the end, keeps the default response behaviour. A writer that cannot switch logs `ServeHTTP:enableFullDuplex` at debug and `next` still runs. The other two `next` calls (disabled bouncer, trusted client) run before any leg reads the body. On HTTP/2 the call is a no-op. Not breaking: no config key, default or dependency changes.

Proof: a root test through `CreateConfig`, `New` and `ServeHTTP` (natively and under Yaegi) with an HTTP/1.1 front, a reverse proxy and a streaming echo origin checks a byte-exact echo and the AppSec byte count for sizes from limit/2 to 3x limit, `Content-Length` and chunked, and with ModSec reading the rest, five runs per row. A real Pester case behind Traefik v3.7.19 posts 1 MiB + 100 KiB to a Python streaming echo (`stream-echo`) on an AppSec router with a 1 MiB limit, with `Content-Length` and chunked, and compares SHA-256.

## What this changes
**Operators.** None.
**Admin users.** None.
**Developers.** Assert a request body to the wafhop replay type only through the package's guarded helper; `ReplayHasUnreadClientBody` is the exported way to ask whether the body still ends in unread client bytes.
**End users.** A backend that answers while it reads now receives the whole request body when the body is larger than `appsecBodyLimit`, instead of a silently truncated one.
