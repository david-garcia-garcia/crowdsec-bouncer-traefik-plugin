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
The write deadline of an own response SHALL be the earliest of `bouncerResponseWriteTimeout` from the start of the response, the deadline of the request context (the router `writeTimeout`) when it has not passed, and, when the context has no deadline, the start of `ServeHTTP` plus `WriteTimeout` of the `*http.Server` in the request context (the entrypoint `writeTimeout`) when that is more than 0. When that entrypoint limit has already passed, the bouncer SHALL leave the deadline of the connection as it is.

#### Scenario: A shorter Traefik limit still applies
- **WHEN** the entrypoint or the router sets a `writeTimeout` shorter than `bouncerResponseWriteTimeout`
- **AND** the client stops reading a response of the bouncer
- **THEN** the request ends at the Traefik limit

### Requirement: An expired response write is one debounced WARN
When writing an own response fails after its deadline, the bouncer SHALL log `client did not read the response before the write deadline; response cut` at WARN through `logger.Debounced` with a 5 second window, with attrs `ip`, `method`, `host`, `path`, `timeout` (the time the response was allowed), and `error`. The line MUST NOT carry the query string.

#### Scenario: Two expired deadlines in one window log once
- **WHEN** two responses reach the write deadline within 5 seconds
- **THEN** one WARN line is logged

### Requirement: A client that closed the connection is logged at DEBUG
When writing an own response fails before its deadline, the bouncer SHALL log `client closed the connection before the response ended` at DEBUG with attrs `ip` and `error`, and MUST NOT log that failure at a higher level.

#### Scenario: A client that closed the connection is not a warning
- **WHEN** the client closes the connection while the bouncer writes a page
- **THEN** no WARN line is logged
- **AND** a DEBUG line names the error
