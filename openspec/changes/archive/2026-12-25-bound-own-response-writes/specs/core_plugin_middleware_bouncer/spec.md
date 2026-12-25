## ADDED Requirements

### Requirement: Own responses are bounded by a write deadline
Every response the bouncer writes itself (ban page, captcha page and redirects, relayed AppSec page, ModSec block, plain-text errors) SHALL be written under a write deadline on the client connection or stream, set when the response starts. It SHALL be flushed before the deadline is cleared, and the deadline SHALL be cleared after a complete response. A request passed to `next` MUST NOT get this deadline. When the client writer does not support one, the response SHALL be written without it.

#### Scenario: A client that stops reading is released
- **WHEN** the bouncer answers with a page larger than the network buffers
- **AND** the client stops reading, over HTTP/1.1 or by keeping the HTTP/2 stream window closed
- **THEN** `ServeHTTP` returns once `bouncerResponseWriteTimeout` has passed

#### Scenario: A small page over HTTP/2 is released too
- **WHEN** the client keeps the stream window at 0
- **AND** the bouncer answers with a ban page of a few hundred bytes
- **THEN** `ServeHTTP` returns once `bouncerResponseWriteTimeout` has passed

#### Scenario: A kept-alive connection outlives the deadline
- **WHEN** a client receives a ban page
- **AND** sends a second request on the same connection after `bouncerResponseWriteTimeout` has passed
- **THEN** it receives the second response

#### Scenario: The application is not bounded
- **WHEN** the request reaches `next`
- **AND** the application streams its response for longer than `bouncerResponseWriteTimeout`
- **THEN** the client receives the whole response

#### Scenario: A small response keeps its Content-Length
- **WHEN** the bouncer writes a body of at most 4096 bytes that sets no `Content-Length`
- **THEN** the response carries `Content-Length` with the size of the body

### Requirement: The shortest write limit wins
The write deadline SHALL be the earliest of `bouncerResponseWriteTimeout` from the start of the response and the limit Traefik put on the request: the context deadline when there is one, otherwise the start of `ServeHTTP` plus `WriteTimeout` of the `*http.Server` in the context when that is more than 0. A context deadline that has passed SHALL be ignored. A server limit that has passed SHALL be left on the connection as it is.

#### Scenario: A shorter Traefik limit still applies
- **WHEN** the entrypoint or the router sets a `writeTimeout` shorter than `bouncerResponseWriteTimeout`
- **AND** the client stops reading a response of the bouncer
- **THEN** the request ends at the Traefik limit

### Requirement: A cut response is marked in the verdict header
When an own response does not reach the client whole and carries the header named by `bouncerRemediationHeadersCustomName`, the bouncer SHALL append `,w=timeout` to its value when the write deadline had passed, and `,w=closed` otherwise. The client's headers are already sent, so the member is only for the access log. The bouncer MUST NOT add the header to a response that has none, and MUST NOT log the cut.

#### Scenario: The deadline cuts a ban page
- **WHEN** a LAPI ban page with verdict `a=ban,r=lapi,o=CAPI` reaches the write deadline
- **THEN** the header map holds `a=ban,r=lapi,o=CAPI,w=timeout` when `ServeHTTP` returns
- **AND** the client was not sent `w`

#### Scenario: The client leaves first
- **WHEN** the client closes the connection while the bouncer writes that page
- **THEN** the header map holds `a=ban,r=lapi,o=CAPI,w=closed`

#### Scenario: A delivered response has no mark
- **WHEN** the client receives the whole page
- **THEN** the verdict has no `w`
