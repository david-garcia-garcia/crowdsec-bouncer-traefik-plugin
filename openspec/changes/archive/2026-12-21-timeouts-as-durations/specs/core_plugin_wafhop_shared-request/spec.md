## MODIFIED Requirements

### Requirement: Client-body failures are classified once
A read failure while buffering SHALL be `ErrClientDisconnected` when the inbound request context is done or the error is `context.Canceled`, `context.DeadlineExceeded`, or `io.ErrUnexpectedEOF`; any other read failure SHALL wrap `ErrClientBodyRead`. When the leg's read deadline expired during the read, the result SHALL be `ErrBodyReadTimeout` whatever the read returned, and that check SHALL come before the client-disconnect check. `appsec.ErrClientDisconnected` and `appsec.ErrClientBodyRead` SHALL be these same values. For either leg the bouncer SHALL answer `ErrClientDisconnected` without writing (optional `error:client-disconnected` header), `ErrClientBodyRead` with HTTP 400 (optional `error:client-body-read` header), and `ErrBodyReadTimeout` with HTTP 400 (optional `error:body-read-timeout` header, `core_plugin_middleware_bouncer`), with no ban, no dropped metrics, no origin, and no leg fallback. Around the WAF call itself a leg SHALL use `wafhop.IsInboundCanceled`, so the WAF client's own timeout stays a WAF failure.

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
