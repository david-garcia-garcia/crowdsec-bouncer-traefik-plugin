---
url: https://github.com/golang/go/blob/go1.25.6/src/net/http/server.go
title: net/http server, unread request body when the response starts
fetched: 2026-12-21
authority: source
ref: golang/go@go1.25.6:src/net/http/server.go
---

`response.fullDuplex` (L465-467): "When fullDuplex is false (the default), we consume any remaining request body before starting to write a response."

`func (c *response) EnableFullDuplex() error` (L507-510): sets `c.fullDuplex = true`, returns nil.

`const maxPostHandlerReadBytes = 256 << 10` (L1148).

`chunkWriter.writeHeader` (from L1294; unread-body block L1414-1480), run when the response header is first written to the wire:
- Condition (L1428): `if w.req.ContentLength != 0 && !w.closeAfterReply && !w.fullDuplex`.
- `w.req.Body` is a server `*body` (L1435-1448): closed -> nothing (closeAfterReply if no EOF); `unreadDataSizeLocked() >= maxPostHandlerReadBytes` -> `tooBig`; otherwise `discard`. Any other Body type (a handler-installed reader) -> `discard` (L1449-1451).
- `discard` (L1453-1474): `io.CopyN(io.Discard, w.reqBody, maxPostHandlerReadBytes+1)`; at EOF the body is closed.
- `tooBig` (L1475): `requestTooLarge()` (L564-570) sets `closeAfterReply`, `requestBodyLimitHit`, and `Connection: close`.
- Comment (L1414-1427): done by default because some clients send the whole request before reading the response and can deadlock otherwise (Issue 15527); "If full duplex mode has been enabled with ResponseController.EnableFullDuplex, then leave the request body alone."
