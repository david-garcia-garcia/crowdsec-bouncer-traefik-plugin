## RENAMED Requirements

- FROM: `### Requirement: AppSec transport Timeout is the effective AppSec seconds`
- TO: `### Requirement: AppSec transport Timeout is the AppSec duration`

## MODIFIED Requirements

### Requirement: AppSec is reclaimed by listener identity
When `appsecEnabled` is true, the owning middleware SHALL reclaim an `appsec.Client` with `reclaim.Open` on the process table (30s grace). The reclaim **ownership** key SHALL be derived from the Traefik middleware name plus AppSec scheme, host, path, resolved key, effective body limit (after the non-positive default), `appsecBodyReadTimeout` and `appsecHttpTimeout` as parsed `time.Duration` values, TLS material, and `appsecUnhealthyBackOffPeriodSecs` (the only backoff knob). AppSec instance slot names, `bouncerEnabled`, bounce knobs, LAPI fields, and per-router AppSec failure action MUST NOT be in that key. Two `Open` calls with different middleware names and otherwise identical AppSec knobs SHALL produce two Clients. Two `Open` calls with the same middleware name and identical knobs SHALL Wake the same Client on reload. A change to any keyed AppSec knob SHALL Open a new Client; `AdoptTransport` MUST NOT be the path that applies timeout or TLS changes.

#### Scenario: Two middleware names do not share AppSec
- **WHEN** two owners Open AppSec with different Traefik names and identical URL, key, and body limit
- **THEN** two AppSec Client incarnations exist

#### Scenario: Timeout change is a new Client
- **WHEN** a second Open for the same middleware name changes only `appsecHttpTimeout`
- **THEN** the second Open returns a different Client incarnation than the first

#### Scenario: Backoff knob change is a new Client
- **WHEN** a second Open for the same middleware name changes only `appsecUnhealthyBackOffPeriodSecs`
- **THEN** the second Open returns a different Client incarnation than the first

#### Scenario: Body read timeout change is a new Client
- **WHEN** a second Open for the same middleware name changes only `appsecBodyReadTimeout`
- **THEN** the ownership keys differ
- **AND** the second Open returns a different Client incarnation than the first

#### Scenario: Same name same knobs Wake
- **WHEN** the holder context for an AppSec ownership key is cancelled and a `New` with the same name and knobs runs before grace ends
- **THEN** the same AppSec Client incarnation is returned

### Requirement: Empty AppSec key falls back to LAPI key
`appsec.Prepare` SHALL copy `lapiKey` into `appsecKey` when the AppSec key is empty, and SHALL copy `lapiScheme` into `appsecScheme` when the AppSec scheme is empty. It MUST NOT copy `lapiHttpTimeout` into `appsecHttpTimeout`. Callers SHALL run `lapi.Prepare` before `appsec.Prepare`.

#### Scenario: Shared bouncer key still works
- **WHEN** the operator sets `lapiKey` and omits `appsecKey` with AppSec enabled
- **THEN** AppSec authenticates with that LAPI key

#### Scenario: AppSec timeout does not copy from LAPI
- **WHEN** `lapiHttpTimeout` is `5s`, `appsecEnabled` is true, and `appsecHttpTimeout` is omitted
- **THEN** AppSec timeout stays 2 seconds

### Requirement: Client body forwards only on body-bearing methods
`Query` SHALL copy a client body to AppSec only when the method is POST, PUT, PATCH, or DELETE. That copy SHALL NOT depend on whether the client declared `Content-Length` or on the HTTP version: a body without `Content-Length` (HTTP/1.1 chunked, HTTP/2 or HTTP/3 without the header) SHALL be read and forwarded like a body with it, under `appsecBodyReadTimeout` (`core_plugin_wafhop_shared-request`). Any other method, including a GET or HEAD that carries a body, SHALL be forwarded as a bodyless GET and its body MUST NOT be read. The original verb SHALL always travel on `X-Crowdsec-Appsec-Verb`. A body that is `http.NoBody` SHALL be forwarded as a bodyless GET. The bouncer's failure action SHALL NOT change which bodies are copied.

#### Scenario: GET with a body is not forwarded as POST
- **WHEN** a GET request carries a readable body
- **THEN** AppSec receives a GET with no body and no `Content-Length`
- **AND** `X-Crowdsec-Appsec-Verb` is `GET`
- **AND** origin can still read the original body in full

#### Scenario: DELETE body is inspected
- **WHEN** a DELETE request carries a body
- **THEN** AppSec receives those bytes as POST
- **AND** an HTTP/2 or HTTP/3 DELETE body without `Content-Length` is forwarded the same way

#### Scenario: Removing Content-Length does not reduce inspection
- **WHEN** two HTTP/2 POST requests carry the same body, one with `Content-Length` and one without
- **THEN** AppSec receives the same bytes for both

#### Scenario: An empty HTTP/2 POST without Content-Length is queried
- **WHEN** an HTTP/2 POST carries an empty body and no `Content-Length`
- **AND** `bouncerAppsecFailureAction` is `ban`
- **THEN** AppSec is queried
- **AND** an allow verdict lets the request reach `next`

### Requirement: AppSec transport Timeout is the AppSec duration
AppSec HTTP construct SHALL set `http.Client.Timeout` and the stored timeout from the parsed `config.AppsecHTTPTimeout`. It MUST NOT read a shared or inherited timeout. Inside `pkg/appsec` the stored field SHALL be `httpTimeout` (`time.Duration`, prefix already dropped). `Query` SHALL use that stored client. `AdoptTransport` SHALL keep last-writing that transport on the same Client only when the ownership key is unchanged. The AppSec ownership key SHALL include `AppsecHTTPTimeout`. Implementations MUST NOT call `EffectiveHTTPTimeout`.

#### Scenario: AppSec timeout change is a new Client
- **WHEN** a later `New` enables AppSec with the same middleware name, URL, key, and body limit and `appsecHttpTimeout` `30s`
- **THEN** the stored transport Timeout is 30 seconds
- **AND** a later Open that changes only that knob is a new Client

#### Scenario: Query hang honors the AppSec timeout
- **WHEN** AppSec is opened through `New` or `Open` with `appsecHttpTimeout` `1s` and `bouncerAppsecFailureAction` passthrough
- **AND** `Query` hits a listener that never accepts
- **THEN** `Query` returns a passthrough allow
- **AND** the call finishes well under 10 seconds

#### Scenario: AppSec timeout knobs change the ownership key
- **WHEN** two AppSec Opens share middleware name, URL, key, and body limit and differ only on `appsecHttpTimeout`
- **THEN** the ownership keys differ
- **AND** two Client incarnations exist

### Requirement: Client disconnect while buffering is not an AppSec query
When `Query` copies a POST, PUT, PATCH, or DELETE body and the read fails, `Query` SHALL return `ErrClientDisconnected` when the inbound request context is already canceled or the error is `context.Canceled`, `context.DeadlineExceeded`, or `io.ErrUnexpectedEOF`. The canceled context SHALL be checked first: net/http cancels it before the read fails on an HTTP/2 stream reset (an error that does not wrap `context.Canceled`) and on an HTTP/1.1 connection read failure (TCP reset, server read timeout). When `appsecBodyReadTimeout` expired during that read, `Query` SHALL return `ErrBodyReadTimeout` instead, whatever the cut read returned, and that check SHALL come first. Any other read error SHALL return `ErrClientBodyRead`, with the read error text in the message. In every case `Query` MUST NOT send a request to the AppSec listener, and `bouncerAppsecFailureAction` SHALL NOT change the result. A client-body read error MUST NOT surface as an AppSec ban. Serving these results is owned by `core_plugin_middleware_bouncer`.

#### Scenario: Canceled body does not reach AppSec
- **WHEN** buffering a readable POST body fails with `context.Canceled`
- **THEN** `Query` returns `ErrClientDisconnected`
- **AND** the AppSec listener is not called
- **AND** `bouncerAppsecFailureAction: ban` does not change that

#### Scenario: HTTP/2 stream reset is a disconnect
- **WHEN** an HTTP/2 client resets the stream (RST_STREAM CANCEL) while its readable body is buffered
- **THEN** `Query` returns `ErrClientDisconnected`, although the read error does not wrap `context.Canceled`

#### Scenario: Slow HTTP/2 upload past the server read timeout
- **WHEN** the server read timeout fires while a readable HTTP/2 body is buffered and the request context is not canceled
- **THEN** `Query` returns `ErrClientBodyRead`
- **AND** the AppSec listener is not called

#### Scenario: Expired body read deadline is not a disconnect
- **WHEN** `appsecBodyReadTimeout` expires while a POST body without `Content-Length` is read
- **AND** the cut read returns an error that would otherwise be classified as client-gone
- **THEN** `Query` returns `ErrBodyReadTimeout`, not `ErrClientDisconnected`
- **AND** the AppSec listener is not called for any `bouncerAppsecFailureAction`
