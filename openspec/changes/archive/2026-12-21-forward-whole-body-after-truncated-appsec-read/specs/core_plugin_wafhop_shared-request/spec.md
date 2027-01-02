## MODIFIED Requirements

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
