## ADDED Requirements

### Requirement: A router with AppSec drops client AppSec control headers from every request
On a router with `bouncerEnabled` true that subscribes to AppSec, the bouncer SHALL remove every inbound header whose name starts with `X-Crowdsec-Appsec-` (any casing) on every request, before client IP resolution, the trusted-client bypass, action rules, and every leg, whatever their outcome. The backend and the legs MUST NOT receive those headers. A router without AppSec MUST NOT remove them.

#### Scenario: Backend does not receive a client control header
- **WHEN** a router with AppSec lets a request through that carries `X-Crowdsec-Appsec-Foo: bar` and `X-Custom: 1`
- **THEN** `next` receives the request without `X-Crowdsec-Appsec-Foo`
- **AND** `next` still receives `X-Custom: 1`

#### Scenario: A non-canonical key is removed
- **WHEN** the inbound header map of a request on a router with AppSec holds the key `x-crowdsec-appsec-transaction-id`
- **THEN** `next` receives no header in the `X-Crowdsec-Appsec-` namespace

#### Scenario: Removal does not depend on the AppSec call
- **WHEN** a request on a router with AppSec carries `X-Crowdsec-Appsec-Foo: bar`
- **AND** a `bypassAppsec` action rule matches it, or the client IP is in `bouncerClientTrustedIps`, or the AppSec gate skips it with backoff action `passthrough`, or no AppSec client is published and `bouncerAppsecFailureAction` is `passthrough`
- **THEN** `next` receives the request without `X-Crowdsec-Appsec-Foo`

#### Scenario: Router without AppSec keeps the headers
- **WHEN** a router that does not subscribe to AppSec lets through a request that carries `X-Crowdsec-Appsec-Foo: bar`
- **THEN** `next` receives `X-Crowdsec-Appsec-Foo: bar`

#### Scenario: Disabled bouncer keeps the headers
- **WHEN** `bouncerEnabled` is false and a request carries `X-Crowdsec-Appsec-Foo: bar`
- **THEN** `next` receives `X-Crowdsec-Appsec-Foo: bar`

### Requirement: Ban page and AppSec share one trace id
When `bouncerTraceHeadersCustomName` is set, the bouncer SHALL derive one trace id per request from the first value of that request header: the value when it is 1 to 200 characters of letters, digits, `_`, `.`, `:`, or `-`, otherwise empty. The ban page `{{ .TraceID }}` and the AppSec policy transaction id SHALL both be that value. When the setting is empty, the AppSec policy transaction id SHALL be empty. A change of `bouncerTraceHeadersCustomName` MUST NOT open a new AppSec client.

#### Scenario: Valid trace value reaches AppSec
- **WHEN** `bouncerTraceHeadersCustomName` is `X-Request-Id` and a request carries `X-Request-Id: req-42` on a router with AppSec
- **THEN** the AppSec request carries `X-Crowdsec-Appsec-Transaction-Id: req-42`

#### Scenario: Invalid trace value is dropped
- **WHEN** `bouncerTraceHeadersCustomName` is `X-Request-Id` and a request carries `X-Request-Id: bad value<x>`
- **THEN** the AppSec request has no `X-Crowdsec-Appsec-Transaction-Id` header
- **AND** a ban page for that request renders `{{ .TraceID }}` empty

#### Scenario: Empty trace value is dropped
- **WHEN** `bouncerTraceHeadersCustomName` is `X-Request-Id` and the request carries no `X-Request-Id`
- **THEN** the AppSec request has no `X-Crowdsec-Appsec-Transaction-Id` header

#### Scenario: Trace header not configured
- **WHEN** `bouncerTraceHeadersCustomName` is empty and a request carries `X-Request-Id: req-42`
- **THEN** the AppSec request has no `X-Crowdsec-Appsec-Transaction-Id` header

#### Scenario: AppSec ban shows the id AppSec used
- **WHEN** `bouncerTraceHeadersCustomName` is `X-Request-Id`, a request carries `X-Request-Id: req-42`, and AppSec answers `ban`
- **THEN** the ban page renders `{{ .TraceID }}` as `req-42`
- **AND** the AppSec request for that request carried `X-Crowdsec-Appsec-Transaction-Id: req-42`
