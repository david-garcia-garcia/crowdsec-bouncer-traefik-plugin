## MODIFIED Requirements

### Requirement: One action covers AppSec 500, unexpected status, and unreachable
`BouncerAppsecFailureAction` SHALL apply to: AppSec HTTP 500; any listener status other than 200, 403, and 500 (including 401 and 502, 503, and 504), whether or not the body is parseable JSON; a transport failure with no HTTP response; and an io error while reading the AppSec response body. It SHALL apply only when AppSec failed to give a usable verdict. A client request body, of known or unknown length, MUST NOT select this action: a POST, PUT, PATCH, or DELETE body without `Content-Length` on any HTTP version SHALL be read and inspected like any other body (`core_plugin_appsec_client`), and a body of unknown length that is not received within `appsecBodyReadTimeout` SHALL be blocked whatever this action says (`core_plugin_wafhop_shared-request`, `core_plugin_middleware_bouncer`). `ban` SHALL drop the request. `passthrough` on 500, an unexpected status, unreachable, or AppSec response-body io error SHALL continue as allow (then `next`), except when AppSec is in use for this request and the URL path has prefix `/crowdsec-internal/challenge/`: then the bouncer SHALL write HTTP 404 and MUST NOT call `next` (`core_plugin_appsec_bot-detection`). `captcha` SHALL use the configured captcha client (`pkg/captcha`), not AppSec JSON `action: captcha`. A listener status other than 200, 403, and 500 SHALL NOT be treated as a structured verdict, even when the body is JSON with a non-empty `action`. HTTP 502, 503, and 504 SHALL use this action the same way any other unexpected status does. They SHALL NOT be logged as `appsecQuery:unreachable`. A transport failure with no HTTP response SHALL stay `appsecQuery:unreachable` at Error, with the transport error as attr `error`, on every failed call (not debounced; the admission gate bounds it), and the returned error SHALL be `appsecQuery:unreachable: <transport error>`. An oversized AppSec response body on HTTP 200 SHALL allow. An oversized body on HTTP 403 SHALL error and MUST NOT use this action. A response-body io error SHALL keep the `appsecQuery:readBody` error string (MUST NOT collapse to `appsecQuery:unreachable`). A classified client disconnect while buffering a request body SHALL NOT use this action (`core_plugin_appsec_client`, `core_plugin_middleware_bouncer`). Any other error during client body buffering SHALL be `ErrClientBodyRead` and SHALL NOT use this action either. HTTP 401 SHALL log WARN `Remediation component is not authenticated.` through `logger.Debounced` with an interval of 5 seconds and SHALL NOT emit the unexpected-status WARN. Each unexpected listener status (not 200, not 401, not 403, not 500) SHALL log WARN `The remediation component returned an unexpected status code` with attr `statusCode`. That WARN SHALL be `logger.Debounced` with an interval of 5 seconds. The key is the message text, so the same text is emitted at most once per that interval even when `statusCode` differs. A response-body io error SHALL log Info `appsecQuery:failure` with attr `error`. HTTP 500 SHALL log Info `appsecQuery:failure` with attr `statusCode` through `logger.Debounced` with an interval of 5 seconds and SHALL NOT emit either WARN. It SHALL apply only when the AppSec hop was admitted (the admission gate allowed the call, or no gate exists). A denied Allow SHALL NOT use this action (`ErrGateSkip`).

#### Scenario: Unreachable passthrough
- **WHEN** AppSec is unreachable and `bouncerAppsecFailureAction` is `passthrough`
- **AND** the URL path is not under `/crowdsec-internal/challenge/`
- **THEN** the request proceeds to `next`

#### Scenario: Unreachable passthrough on a challenge path is 404
- **WHEN** AppSec is unreachable or unpublished and `bouncerAppsecFailureAction` is `passthrough`
- **AND** AppSec is in use for this request
- **AND** the URL path has prefix `/crowdsec-internal/challenge/`
- **THEN** the client status is 404
- **AND** `next` is not called

#### Scenario: Unreachable ban
- **WHEN** AppSec is unreachable and `bouncerAppsecFailureAction` is `ban`
- **THEN** the client is forbidden with `ReasonAPPSEC`

#### Scenario: Unreachable logs say why
- **WHEN** two AppSec calls fail with a connection error
- **THEN** two Error `appsecQuery:unreachable` lines are logged
- **AND** each has attr `error` with the connection error

#### Scenario: Reverse-proxy HTTP 502, 503, or 504 passthrough
- **WHEN** the AppSec listener returns HTTP 502, 503, or 504 and `bouncerAppsecFailureAction` is `passthrough`
- **AND** the URL path is not under `/crowdsec-internal/challenge/`
- **THEN** the request proceeds to `next`
- **AND** the client logs WARN `The remediation component returned an unexpected status code` with that status code

#### Scenario: Reverse-proxy HTTP 502, 503, or 504 ban
- **WHEN** the AppSec listener returns HTTP 502, 503, or 504 and `bouncerAppsecFailureAction` is `ban`
- **THEN** the client is forbidden with `ReasonAPPSEC`

#### Scenario: HTTP/2 body without Content-Length is not a failure action
- **WHEN** an HTTP/2 or HTTP/3 POST, PUT, PATCH, or DELETE carries a body without `Content-Length` that ends before `appsecBodyReadTimeout`
- **AND** `bouncerAppsecFailureAction` is `ban`
- **THEN** AppSec receives that body as POST
- **AND** the request is not dropped unless AppSec returns a verdict that drops it

#### Scenario: Passthrough does not skip inspection of a body without Content-Length
- **WHEN** an HTTP/2 or HTTP/3 POST carries a body without `Content-Length` and `bouncerAppsecFailureAction` is `passthrough`
- **THEN** AppSec receives that body as POST, not a headers-only GET

#### Scenario: AppSec response-body read io error passthrough
- **WHEN** reading the AppSec response body fails with an io error and `bouncerAppsecFailureAction` is `passthrough`
- **AND** the URL path is not under `/crowdsec-internal/challenge/`
- **THEN** the request proceeds to `next`

#### Scenario: AppSec response-body read io error ban
- **WHEN** reading the AppSec response body fails with an io error and `bouncerAppsecFailureAction` is `ban`
- **THEN** the client is forbidden and the error string keeps `appsecQuery:readBody`

#### Scenario: Client disconnect is not a failure action
- **WHEN** buffering a POST, PUT, PATCH, or DELETE body for AppSec fails because the client disconnected or canceled
- **THEN** `bouncerAppsecFailureAction` does not choose ban, passthrough, or captcha

#### Scenario: HTTP 401 passthrough allows
- **WHEN** the AppSec listener returns HTTP 401 with no parseable JSON `action` and `bouncerAppsecFailureAction` is `passthrough`
- **AND** the URL path is not under `/crowdsec-internal/challenge/`
- **THEN** Query returns allow and the bouncer calls `next`
- **AND** the client logs WARN `Remediation component is not authenticated.`

#### Scenario: HTTP 401 ban forbids
- **WHEN** the AppSec listener returns HTTP 401 with no parseable JSON `action` and `bouncerAppsecFailureAction` is `ban`
- **THEN** Query forbids with `appsecQuery statusCode:401`

#### Scenario: HTTP 401 captcha serves captcha
- **WHEN** the AppSec listener returns HTTP 401 with no parseable JSON `action` and `bouncerAppsecFailureAction` is `captcha`
- **THEN** Query returns `ErrFailureCaptcha` and the bouncer serves the captcha client

#### Scenario: Unexpected status passthrough allows
- **WHEN** the AppSec listener returns an unexpected status (not 200, not 401, not 403, not 500) and `bouncerAppsecFailureAction` is `passthrough`
- **AND** the URL path is not under `/crowdsec-internal/challenge/`
- **THEN** Query returns allow and the bouncer calls `next`
- **AND** the client logs WARN `The remediation component returned an unexpected status code` with that status code

#### Scenario: Unexpected status warn is debounced
- **WHEN** the AppSec listener returns HTTP 418 and then HTTP 502 within 5 seconds
- **THEN** WARN `The remediation component returned an unexpected status code` is emitted once
- **AND** both requests still use `bouncerAppsecFailureAction`

#### Scenario: Parseable body on an unexpected status is not a verdict
- **WHEN** the AppSec listener returns HTTP 401 with `{"action":"ban"}` and `bouncerAppsecFailureAction` is `passthrough`
- **AND** the URL path is not under `/crowdsec-internal/challenge/`
- **THEN** Query returns allow

#### Scenario: Gate skip is not a failure action
- **WHEN** the AppSec Gate denies Allow
- **THEN** `bouncerAppsecFailureAction` does not choose ban, passthrough, or captcha

### Requirement: AppSec gate skip uses bouncerAppsecBackOffAction
When the AppSec gate denies Allow, AppSec SHALL NOT be called and `bouncerAppsecFailureAction` SHALL NOT decide. The router SHALL apply its own `bouncerAppsecBackOffAction`: `passthrough` (default; empty means `passthrough`) continues, then ModSec if subscribed; `ban` writes the ban template with RemediationReason `APPSEC`; `captcha` serves the router's captcha gate. `ban` and `captcha` SHALL use header reason `appsec-backoff` and origin `plugin:appsec_failure`. The client body SHALL be read before admission whether or not the gate is backing off, so a body that does not arrive whole is answered as a client-body outcome, never as a skip, and the backoff action does not apply to it.

#### Scenario: After trip, default skip passes even when FailureAction is ban
- **WHEN** the AppSec Gate denies Allow
- **AND** `bouncerAppsecFailureAction` is `ban` and `bouncerAppsecBackOffAction` is omitted
- **THEN** the client is not forbidden for that skip
- **AND** AppSec is not called

#### Scenario: Backoff action ban forbids the skip
- **WHEN** the AppSec Gate denies Allow
- **AND** `bouncerAppsecBackOffAction` is `ban`
- **THEN** the client is forbidden with RemediationReason `APPSEC` and header `ban:appsec-backoff`
- **AND** AppSec is not called

#### Scenario: Backoff action captcha serves the router's captcha
- **WHEN** the AppSec Gate denies Allow
- **AND** `bouncerAppsecBackOffAction` is `captcha` and the router has a usable captcha client
- **THEN** the router's captcha challenge is served with header `captcha:appsec-backoff`

#### Scenario: A stalled body while backing off is still blocked
- **WHEN** the AppSec Gate is backing off
- **AND** a POST without `Content-Length` does not arrive within `appsecBodyReadTimeout`
- **THEN** the response is HTTP 400 with no ban
- **AND** AppSec is not called
