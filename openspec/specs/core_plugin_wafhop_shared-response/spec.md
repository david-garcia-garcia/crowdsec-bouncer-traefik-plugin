# core_plugin_wafhop_shared-response Specification

## Purpose
How the AppSec and ModSec legs read a WAF response, release its connection, and relay its page to the client.

## Requirements
### Requirement: A WAF response is read whole and its connection released before the client write
AppSec and ModSec SHALL read the body of a WAF response they use through `wafhop.ReadResponseBody`, which reads it whole up to `wafhop.ResponseBodyLimit` (1048576 bytes) and returns `wafhop.ErrResponseTooLarge` for a longer one. Both legs SHALL release every WAF response with `wafhop.ReleaseResponse`, which drains at most 262144 bytes so the connection can be reused, then closes. The release SHALL happen before the bouncer writes to the client, so the client's reading speed MUST NOT decide how long a WAF connection is held.

#### Scenario: Stalled clients do not hold sidecar connections
- **WHEN** `modsecMaxConnections` clients get a ModSec block page larger than the network buffers and stop reading it
- **THEN** another request is inspected without waiting for them

#### Scenario: A slow reader gets the whole page
- **WHEN** a client takes longer than `modsecHttpTimeout` to read a ModSec block page
- **THEN** it receives every byte of the page

#### Scenario: A page at the cap is read whole
- **WHEN** the WAF response body is exactly 1048576 bytes
- **THEN** `ReadResponseBody` returns all of it
- **AND** one more byte returns `ErrResponseTooLarge`

### Requirement: A response over the cap is an answer for the backoff gate
A WAF response over the cap SHALL be reported to that leg's gate as success, because the WAF answered.

#### Scenario: An oversized AppSec answer ends the backoff
- **WHEN** the AppSec gate lets a probe through and AppSec answers HTTP 403 with a body over the cap
- **THEN** the gate records success and the next request calls AppSec

### Requirement: A relayed page carries its length and a failed write is logged
On both legs, a relayed WAF page SHALL carry its `Content-Length` when the method and status allow a body. A HEAD or 304 response SHALL carry no body, and a `Content-Length` the WAF sent on it SHALL be kept. A write to the client that fails SHALL log one WARN line.

#### Scenario: A chunked page gets its length
- **WHEN** the sidecar answers HTTP 403 with a chunked page
- **THEN** the client response carries the page and its `Content-Length`

#### Scenario: HEAD keeps the length of the page
- **WHEN** the sidecar answers a HEAD request with HTTP 403 and `Content-Length: 548`
- **THEN** the client response carries `Content-Length: 548` and no body
