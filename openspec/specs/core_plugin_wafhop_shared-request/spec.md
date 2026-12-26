## Purpose

`package wafhop` holds the inbound-request rules the WAF legs (AppSec and ModSec) share: how a client body is buffered under a leg's limit and, when it has no `Content-Length`, under the leg's total read deadline; how that deadline, a client that left, and a broken body are told apart; and which headers stay off the WAF copy. Each leg keeps its own settings (`appsecBodyLimit`, `modsecBodyLimit`, `appsecBodyReadTimeout`, `modsecBodyReadTimeout`, `bouncerAppsecFailureAction`, `bouncerModsecFailureAction`); this package holds no setting.

## Requirements

### Requirement: ReadBody buffers under the leg's limit and restores the body
`wafhop.ReadBody` SHALL take the leg's limit, limit mode, read deadline, and per-request read-deadline control. It SHALL buffer the client body and SHALL replace `req.Body` so `next` reads every client byte. `TruncateAtLimit` (AppSec) SHALL return at most `limit` bytes. `RejectOverLimit` (ModSec) SHALL return `ErrBodyTooLarge` for a body longer than `limit`. `limit` SHALL be positive: there is no uncapped mode, and every caller SHALL pass its leg's effective limit. It SHALL read at most `limit + 1` bytes and MUST NOT size a buffer from a Content-Length larger than `limit`. A body an earlier leg buffered whole and nobody read since SHALL be returned without a second read or copy, SHALL still be checked against this leg's limit, and SHALL NOT start this leg's read deadline. When `req.Body` still ends in the unread client body as the bouncer calls `next` (AppSec truncated it and no later leg read the rest), the bouncer SHALL enable full duplex on the response first, so an origin that starts its response while it still reads the request body gets every client byte; when the response cannot be switched to full duplex, the bouncer SHALL log that at debug and SHALL still call `next`. A body the legs buffered whole SHALL NOT switch the response to full duplex.

#### Scenario: AppSec truncation keeps the rest for origin
- **WHEN** `appsecBodyLimit` is 4 and the body is `0123456789`
- **THEN** AppSec receives `0123`
- **AND** `next` reads `0123456789`

#### Scenario: An origin that answers while it reads gets the whole body over the AppSec limit
- **WHEN** `appsecBodyLimit` is 1048576, ModSec is not subscribed, and an HTTP/1.1 client sends a body of 1048576 + 102400 bytes, with `Content-Length` or chunked
- **AND** the origin starts its response while it still reads the request body
- **THEN** AppSec receives the first 1048576 bytes
- **AND** the origin reads every byte the client sent

#### Scenario: A body ModSec read whole needs no full duplex
- **WHEN** AppSec truncated the body at `appsecBodyLimit`
- **AND** ModSec then read the rest within `modsecBodyLimit`
- **THEN** `next` reads every client byte from the buffered body
- **AND** the response is not switched to full duplex

#### Scenario: A response that cannot run full duplex still reaches origin
- **WHEN** AppSec truncated the body and no later leg read the rest
- **AND** the response writer cannot be switched to full duplex
- **THEN** the bouncer logs that at debug
- **AND** the request still reaches `next`

#### Scenario: Both legs share one buffer
- **WHEN** AppSec and ModSec are both subscribed and the body is shorter than both limits
- **THEN** the client body is read once
- **AND** ModSec forwards the same bytes AppSec buffered

#### Scenario: ModSec limit still applies to a reused body
- **WHEN** AppSec buffered a 10-byte body whole
- **AND** `modsecBodyLimit` is 5
- **THEN** ModSec answers HTTP 413

#### Scenario: A reused body does not wait again
- **WHEN** AppSec buffered a body of unknown length whole
- **THEN** ModSec returns the same bytes without reading from the client
- **AND** ModSec's read deadline does not start

### Requirement: Client-body failures are classified once
A read failure while buffering SHALL be `ErrClientDisconnected` when the inbound request context is done or the error is `context.Canceled`, `context.DeadlineExceeded`, or `io.ErrUnexpectedEOF`; any other read failure SHALL wrap `ErrClientBodyRead`. When the leg's read deadline expired during the read, the result SHALL be `ErrBodyReadTimeout` whatever the read returned, and that check SHALL come before the client-disconnect check. `appsec.ErrClientDisconnected` and `appsec.ErrClientBodyRead` SHALL be these same values. For either leg the bouncer SHALL answer `ErrClientDisconnected` without writing (optional `a=error,r=client-disconnected` header), `ErrClientBodyRead` with HTTP 400 (optional `a=error,r=client-body-read` header), and `ErrBodyReadTimeout` with HTTP 400 (optional `a=error,r=body-read-timeout` header, `core_plugin_middleware_bouncer`), with no ban, no dropped metrics, no origin, and no leg fallback. Around the WAF call itself a leg SHALL use `wafhop.IsInboundCanceled`, so the WAF client's own timeout stays a WAF failure.

#### Scenario: ModSec upload reset is not a failure
- **WHEN** the client resets while ModSec buffers its body
- **THEN** ModSec does not call the sidecar
- **AND** the bouncer writes nothing and does not apply `bouncerModsecFailureAction`

#### Scenario: Sidecar timeout is a WAF failure
- **WHEN** the sidecar does not answer within `modsecHttpTimeout`
- **THEN** the request follows `bouncerModsecFailureAction`
- **AND** the gate records a failure

#### Scenario: A deadline cut is not a disconnect
- **WHEN** the read deadline cuts an HTTP/1.1 chunked body read
- **AND** the cut cancels the inbound request context
- **THEN** `ReadBody` returns `ErrBodyReadTimeout`, not `ErrClientDisconnected`

### Requirement: The WAF copy omits a static hop-by-hop list
Both legs SHALL build the WAF copy with `wafhop.CopyEndToEndHeaders`, omitting `Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `Proxy-Connection`, `TE`, `Trailer`, `Trailers`, `Transfer-Encoding`, `Upgrade`, and the client `Content-Length`. Names the client lists in its own `Connection` header MUST still be copied, and the list MUST NOT be a pattern, so a client cannot hide a header from the WAF. The AppSec verdict relay and the ModSec copied block SHALL use `wafhop.IsHopByHopHeader` for the same list.

#### Scenario: Connection cannot hide Cookie
- **WHEN** the client sends `Connection: Cookie` and a `Cookie` header
- **THEN** the WAF copy carries `Cookie`

#### Scenario: WebSocket handshake copy has no Upgrade
- **WHEN** a WebSocket handshake is inspected by ModSec
- **THEN** the sidecar copy has no `Upgrade` or `Connection` header
- **AND** the request passed to `next` keeps both

### Requirement: Every WAF leg reads a body of any length
AppSec and ModSec SHALL read every body they forward through `wafhop.ReadBody`. Neither leg SHALL skip, drop, or inspect headers only because a body has no `Content-Length` or because of the HTTP version: HTTP/1.1 chunked, HTTP/2, and HTTP/3 bodies of unknown length SHALL be inspected like a body with a declared length. A body MUST NOT select a leg's failure action. Neither leg SHALL keep a private copy of these rules.

#### Scenario: ModSec inspects an HTTP/2 POST without Content-Length
- **WHEN** a POST arrives over HTTP/2 with no Content-Length and a body that ends
- **AND** `bouncerModsecFailureAction` is `passthrough`
- **THEN** ModSec reads the body
- **AND** the sidecar receives those bytes

#### Scenario: ModSec ban does not drop an HTTP/2 POST without Content-Length
- **WHEN** a POST arrives over HTTP/2 with no Content-Length and a body that ends
- **AND** `bouncerModsecFailureAction` is `ban`
- **THEN** the sidecar is called with that body
- **AND** the response is not `a=ban,r=modsec-failure`

#### Scenario: Restic repository creation reaches the WAF
- **WHEN** a POST arrives over HTTP/2 with an empty body and no Content-Length
- **AND** AppSec and ModSec are both subscribed with default settings
- **THEN** AppSec and the sidecar are both called
- **AND** a clean verdict lets the request reach `next`

### Requirement: A body of unknown length is read under the leg's total read deadline
When `ReadBody` reads a body of unknown length from the client, it SHALL bound that read by the leg's total read deadline (`appsecBodyReadTimeout` or `modsecBodyReadTimeout`), counted from the start of this read: the time to receive the body, not an idle timeout. On expiry it SHALL cut the read and return `ErrBodyReadTimeout`. A body with a declared length SHALL NOT get this deadline.

#### Scenario: A stalled HTTP/2 body is cut at the deadline
- **WHEN** an HTTP/2 POST without Content-Length sends 2 bytes and then nothing
- **AND** the leg's read deadline is 1 second
- **THEN** `ReadBody` returns `ErrBodyReadTimeout` after about 1 second
- **AND** the WAF is not called

#### Scenario: A body with Content-Length gets no plugin deadline
- **WHEN** a POST with a declared Content-Length sends its bytes slower than the leg's read deadline
- **THEN** `ReadBody` does not cut the read
- **AND** only the server's own read timeout bounds it

### Requirement: The read deadline cuts the read without changing the success path
On expiry `ReadBody` SHALL cut the in-flight read through the per-request read-deadline control the bouncer passes in, and SHALL close the body instead when that control is missing or returns an error. It SHALL NOT start a goroutine of its own. A read that ends before the deadline MUST NOT change the connection's read deadline, so the server's own read timeout still bounds the rest of an oversize body.

#### Scenario: A stalled HTTP/1.1 chunked body is cut at the deadline
- **WHEN** an HTTP/1.1 chunked POST sends 2 bytes and then nothing
- **AND** the per-request read-deadline control is available
- **THEN** `ReadBody` returns `ErrBodyReadTimeout` after about the leg's read deadline

#### Scenario: The rest of an oversize body keeps the server read timeout
- **WHEN** AppSec reads the first `appsecBodyLimit` bytes of a longer body of unknown length in time
- **THEN** the connection read deadline is unchanged
- **AND** the rest of the body streams to `next` under the server's own read timeout

### Requirement: A request body is read to at most the largest WAF limit plus one byte
Before the plugin calls `next` or answers a request, it SHALL have read at most `L + 1` bytes of the client body, where `L` is the largest effective body limit among the WAF legs that run for that request. The bound SHALL hold whatever the `Content-Length`, transfer encoding, or HTTP version. A leg that finds a prefix an earlier leg buffered SHALL read that prefix first. A body longer than `L` SHALL be read whole only when the operator sets a limit at least as large as that body.

#### Scenario: Omitted AppSec limit bounds a 2 GiB body
- **WHEN** a router runs AppSec with `appsecBodyLimit` omitted
- **AND** a 2 GiB POST arrives with `Content-Length`, as HTTP/1.1 chunked, or as HTTP/2 without `Content-Length`
- **THEN** at most 10485761 bytes of the body have been read when `next` is called
- **AND** the request reaches `next`

#### Scenario: Zero or negative AppSec limit bounds the read like the default
- **WHEN** a router runs AppSec with `appsecBodyLimit` set to `0` or `-1`
- **AND** a 2 GiB POST arrives
- **THEN** at most 10485761 bytes of the body have been read when `next` is called

#### Scenario: Omitted ModSec limit rejects a 2 GiB body after the limit
- **WHEN** a router runs ModSec with `modsecBodyLimit` omitted
- **AND** a 2 GiB POST arrives with or without `Content-Length`
- **THEN** the plugin answers HTTP 413
- **AND** at most 8388609 bytes of the body have been read
- **AND** `next` is not called

#### Scenario: Both legs read to the larger limit plus one byte
- **WHEN** a router runs AppSec and ModSec with both body limits omitted
- **AND** a 2 GiB HTTP/2 POST without `Content-Length` arrives
- **THEN** the plugin answers HTTP 413
- **AND** at most 10485761 bytes of the body have been read
- **AND** with `appsecBodyLimit: 1048576` instead, at most 8388609 bytes have been read

#### Scenario: An explicit larger limit reads the body whole
- **WHEN** a router runs AppSec with `appsecBodyLimit: 67108864`
- **AND** a 33554432-byte POST arrives
- **THEN** the whole body has been read when `next` is called

### Requirement: WAF calls use HTTP/2
The AppSec and ModSec HTTP clients SHALL be built with `wafhop.NewClient`, which allows HTTP/2 only: without TLS (prior knowledge) for an `http` WAF, and negotiated in the TLS handshake for an `https` WAF. There SHALL be no fallback to HTTP/1.1: a WAF that does not speak HTTP/2 is unavailable.

#### Scenario: HTTP/2 without TLS
- **WHEN** a WAF leg calls an `http` WAF that accepts HTTP/2
- **THEN** the WAF receives the request over HTTP/2

#### Scenario: An HTTP/1.1 WAF is unavailable
- **WHEN** a WAF leg calls a WAF that only speaks HTTP/1.1
- **THEN** the call is a transport error

### Requirement: The calls in progress on a WAF are bounded
Each call in progress SHALL have a connection of its own, kept and reused by later calls, because a WAF such as nginx serves one connection with one worker process. `wafhop.Client` SHALL hold one slot per call, from before the request is sent until the WAF answers, with as many slots as the leg's maximum connections. A call that finds no free slot SHALL wait until one is free, its context ends, or the leg's HTTP timeout, which also counts the wait. A call that ends while it waits MUST NOT reach the WAF. `wafhop.Client` MUST NOT pass an interpreted `http.RoundTripper` or response body to `net/http`: Yaegi v2 would retain every request.

#### Scenario: One connection per call in progress
- **WHEN** calls run one after another
- **THEN** they share one connection
- **AND** three calls in progress together use three connections

#### Scenario: A client that leaves while it waits
- **WHEN** every slot is held
- **AND** the context of a waiting call ends
- **THEN** that call returns the context's error
- **AND** the WAF is not called

### Requirement: A client that leaves ends the WAF call
The AppSec and ModSec calls SHALL run on the inbound request's context, so a client that leaves ends its call without closing the connection. The leg SHALL return `ErrClientDisconnected`, MUST NOT apply its failure action, and MUST NOT Report to its gate.

#### Scenario: Clients that leave share one connection
- **WHEN** more clients than the failure budget, one after another, leave while the WAF holds their request
- **THEN** each call ends well before the leg's HTTP timeout
- **AND** the leg opened one connection
- **AND** the next request is inspected
