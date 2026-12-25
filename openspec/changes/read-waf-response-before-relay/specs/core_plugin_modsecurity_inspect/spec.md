## MODIFIED Requirements

### Requirement: Failure action applies when the sidecar gives no verdict
Per-router `bouncerModsecFailureAction` SHALL be `passthrough` (default, call `next`), `ban`, or `captcha`, validated like `bouncerLapiFailureAction` and `bouncerAppsecFailureAction` (`captcha` needs a captcha instance name). Empty SHALL be `passthrough` (`configuration.EffectiveModsecFailureAction`). It SHALL apply to `ErrUnavailable` and to a missing subscribed ModSec client. `ban` SHALL write the operator ban template with `bouncerRemediationStatusCode`, RemediationReason `MODSEC`, header `a=ban,r=modsec-failure`, and usage-metrics origin `plugin:modsec_failure`. `captcha` SHALL serve this router's captcha gate with header `a=captcha,r=modsec-failure` and the same origin. It MUST NOT apply to a 3xx/4xx, whether its page is copied or not, HTTP 413, a gate skip, a client-body error, or an expired body read deadline (`core_plugin_middleware_bouncer`). An inbound cancel before or during the sidecar hop SHALL be `wafhop.ErrClientDisconnected`: nothing written by ModSec, no gate Record, no failure action, no `next` (`core_plugin_wafhop_shared-request`).

#### Scenario: Default passthrough on sidecar 5xx
- **WHEN** `bouncerModsecFailureAction` is omitted and the sidecar returns HTTP 500
- **THEN** the request proceeds to `next`
- **AND** no remediation header is set

#### Scenario: Ban on sidecar 5xx
- **WHEN** `bouncerModsecFailureAction` is `ban` and the sidecar returns HTTP 500
- **THEN** the response is the ban template with reason `MODSEC` and `a=ban,r=modsec-failure`
- **AND** `next` is not called

#### Scenario: Captcha on an unreachable sidecar
- **WHEN** `bouncerModsecFailureAction` is `captcha` and the sidecar is unreachable
- **THEN** the router's captcha page is served with `a=captcha,r=modsec-failure`

#### Scenario: Missing client applies the failure action
- **WHEN** the router subscribes to ModSec and no ModSec client is published
- **AND** `bouncerModsecFailureAction` is `ban`
- **THEN** the response is the ban template with `a=ban,r=modsec-failure`

#### Scenario: Inbound cancel is client disconnected
- **WHEN** the inbound context is canceled before or during the sidecar hop
- **THEN** ModSec writes nothing and the bouncer answers client disconnected
- **AND** the gate is not Recorded
- **AND** `next` is not called

#### Scenario: Passthrough does not let a stalled body through
- **WHEN** `bouncerModsecFailureAction` is `passthrough`
- **AND** a body without Content-Length does not arrive within `modsecBodyReadTimeout`
- **THEN** the response is HTTP 400 with `a=error,r=body-read-timeout`
- **AND** `next` is not called

### Requirement: Inspect returns a verdict or a classified error and never writes the response
`(*modsecurity.Client).Inspect(req, dl)` SHALL take the inbound request and its per-request read-deadline control, SHALL return `(*modsecurity.Block, error)`, and MUST NOT write the client response. `nil, nil` SHALL mean allow (sidecar 2xx). A non-nil block SHALL mean sidecar 3xx or 4xx and SHALL hold the status, the headers and the whole page, with the sidecar connection already released (`core_plugin_wafhop_shared-response`); the bouncer SHALL set the remediation header `a=ban,r=modsec` (when `bouncerRemediationHeadersCustomName` is set), record one dropped request with origin `modsec` and remediation `ban`, and send it with `modsecurity.WriteBlock`. An error SHALL be one of `modsecurity.ErrUnavailable` (no verdict), `modsecurity.ErrBlockPageUnusable`, `modsecurity.ErrGateSkip`, `modsecurity.ErrBodyTooLarge` (the same value as `wafhop.ErrBodyTooLarge`), `wafhop.ErrClientDisconnected`, `wafhop.ErrClientBodyRead`, or `wafhop.ErrBodyReadTimeout`. `ErrUnavailable` SHALL cover a transport error or the sidecar client timeout, sidecar 5xx, a sidecar request that could not be built, and an admission error; it MUST NOT cover anything about the client body. A body on any method SHALL be read and forwarded whether or not it has a `Content-Length`. On `ErrBodyTooLarge` the bouncer SHALL answer HTTP 413 and the sidecar MUST NOT be called.

#### Scenario: Block is returned, not written
- **WHEN** the sidecar returns HTTP 403
- **THEN** `Inspect` returns that status, its headers and its page with a nil error
- **AND** nothing is written to the client until the bouncer calls `WriteBlock`

#### Scenario: Streamed POST is inspected whatever the failure action
- **WHEN** a POST arrives over HTTP/2 with no Content-Length and a body that ends
- **AND** `bouncerModsecFailureAction` is `passthrough`, `ban`, or `captcha`
- **THEN** the sidecar receives that body
- **AND** `Inspect` does not return `ErrUnavailable` for it

#### Scenario: Removing Content-Length does not get an attack past CRS
- **WHEN** an HTTP/2 POST without Content-Length carries a body that CRS blocks
- **THEN** `Inspect` returns the sidecar block
- **AND** the request does not reach `next`

#### Scenario: A stalled body is a read timeout
- **WHEN** an HTTP/2 POST without Content-Length sends 2 bytes and then nothing
- **THEN** `Inspect` returns `wafhop.ErrBodyReadTimeout` after `modsecBodyReadTimeout`
- **AND** the sidecar is not called

## ADDED Requirements

### Requirement: A block without a usable page is still a block
When the sidecar answers HTTP 3xx or 4xx and its page is over the cap or cannot be read to its end, `Inspect` SHALL return `modsecurity.ErrBlockPageUnusable`, SHALL Report success to the Gate, and SHALL log WARN `crowdsec modsec block page unusable` (`modsecurity.MsgBlockPageUnusable`) through `logger.Debounced` with a 5 second window, with attrs `host`, `statusCode`, and `error`. The bouncer SHALL answer with the ban template, `bouncerRemediationStatusCode`, RemediationReason `MODSEC`, header `a=ban,r=modsec`, and usage-metrics origin `modsec`. It MUST NOT call `next` and MUST NOT apply `bouncerModsecFailureAction`: the sidecar's status is the verdict. A client that leaves while the page is read SHALL be `wafhop.ErrClientDisconnected`, with no Report.

#### Scenario: An oversized block page is replaced
- **WHEN** the sidecar answers HTTP 403 with a page over 1048576 bytes
- **AND** `bouncerModsecFailureAction` is `passthrough`
- **THEN** the client receives the ban template with reason `MODSEC` and `a=ban,r=modsec`
- **AND** `next` is not called

#### Scenario: A sidecar that breaks in the middle of the page
- **WHEN** the sidecar answers HTTP 403 and closes the connection, or stalls until `modsecHttpTimeout`, before the page ends
- **THEN** the client receives the ban template with `a=ban,r=modsec`
- **AND** none of the incomplete page is sent

#### Scenario: Broken pages do not start the backoff
- **WHEN** the sidecar breaks more block pages in a row than the gate's failure budget
- **THEN** the next request still calls the sidecar

#### Scenario: The client leaves while the page is read
- **WHEN** the client disconnects while the plugin reads the block page
- **THEN** `Inspect` returns `wafhop.ErrClientDisconnected`
- **AND** the Gate is not Reported
