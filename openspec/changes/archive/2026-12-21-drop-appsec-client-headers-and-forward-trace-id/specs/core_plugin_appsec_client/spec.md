## ADDED Requirements

### Requirement: Query forwards no client AppSec control header
`Query` MUST NOT copy onto the AppSec request any client header whose name starts with `X-Crowdsec-Appsec-`, compared case-insensitively, whatever its casing in the inbound header map. The only `X-Crowdsec-Appsec-*` headers on the AppSec request SHALL be the ones `Query` sets itself. Other client headers SHALL still be copied.

#### Scenario: Client transaction id is not forwarded
- **WHEN** a client request carries `X-Crowdsec-Appsec-Transaction-Id: client-chosen`
- **AND** the policy carries no transaction id
- **THEN** the AppSec request has no `X-Crowdsec-Appsec-Transaction-Id` header

#### Scenario: A non-canonical key is dropped too
- **WHEN** the inbound header map holds the key `x-crowdsec-appsec-transaction-id`
- **THEN** the AppSec request carries no header in the `X-Crowdsec-Appsec-` namespace from that key

#### Scenario: Client HTTP version is dropped when ProtoMajor is 0
- **WHEN** a client request whose `ProtoMajor` is 0 carries `X-Crowdsec-Appsec-Http-Version: 09`
- **THEN** the AppSec request has no `X-Crowdsec-Appsec-Http-Version` header

#### Scenario: Any other name in the namespace is dropped
- **WHEN** a client request carries `X-Crowdsec-Appsec-Foo: bar`
- **THEN** the AppSec request has no `X-Crowdsec-Appsec-Foo` header
- **AND** a client `X-Custom: 1` header is still forwarded

#### Scenario: Headers the plugin sets carry the plugin's values
- **WHEN** a client request carries `X-Crowdsec-Appsec-Ip`, `X-Crowdsec-Appsec-Host`, or `X-Crowdsec-Appsec-Api-Key`
- **THEN** each of those headers on the AppSec request carries exactly one value, the one the plugin sets

### Requirement: Query sends the policy transaction id
The per-request AppSec policy SHALL carry an optional transaction id. When it is non-empty, `Query` SHALL set `X-Crowdsec-Appsec-Transaction-Id` on the AppSec request to exactly that value, once. When it is empty, `Query` MUST NOT send that header. `Query` MUST NOT read the transaction id from a client header itself. The transaction id MUST NOT be part of the AppSec leg identity.

#### Scenario: Policy transaction id is sent
- **WHEN** `Query` runs with a policy transaction id `req-42`
- **THEN** the AppSec request carries `X-Crowdsec-Appsec-Transaction-Id: req-42` and no other value for that header

#### Scenario: Policy transaction id wins over a client value
- **WHEN** a client request carries `X-Crowdsec-Appsec-Transaction-Id: client-chosen`
- **AND** `Query` runs with a policy transaction id `req-42`
- **THEN** the AppSec request carries `X-Crowdsec-Appsec-Transaction-Id: req-42` only

#### Scenario: Empty policy transaction id sends nothing
- **WHEN** `Query` runs with an empty policy transaction id
- **THEN** the AppSec request has no `X-Crowdsec-Appsec-Transaction-Id` header

## MODIFIED Requirements

### Requirement: Forward path strips hop-by-hop headers
`Query` MUST NOT copy connection-scoped headers onto the AppSec request: `Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade` (RFC 7230 section 6.1 with errata 4522). The match SHALL be case-insensitive. `Query` MUST NOT additionally strip header names listed in the client's own `Connection` header: that would let a client hide arbitrary headers (for example `Cookie`) from AppSec. End-to-end headers SHALL still be copied verbatim, except client headers in the `X-Crowdsec-Appsec-` namespace ("Query forwards no client AppSec control header").

#### Scenario: Hop-by-hop headers never reach the listener
- **WHEN** a client request carries `Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`, or `Upgrade`
- **THEN** none of those headers are present on the AppSec request
- **AND** `Cookie` and `X-Forwarded-For` are still forwarded

### Requirement: Query forwards client HTTP version
`Query` SHALL set `X-Crowdsec-Appsec-Http-Version` on the outbound AppSec request to two ASCII digits, major then minor, from the inbound request `ProtoMajor` and `ProtoMinor`. HTTP/1.0 SHALL be `10`, HTTP/1.1 SHALL be `11`, HTTP/2 SHALL be `20`, HTTP/3 SHALL be `30`. `Query` SHALL omit that header when `ProtoMajor` is 0; a client value of that header is not forwarded either ("Query forwards no client AppSec control header"). `Query` MUST NOT parse `Request.Proto` to invent the digits. `Query` MUST NOT snapshot HTTP version on the inbound-request constructor. The other `X-Crowdsec-Appsec-*` headers `Query` sets SHALL NOT depend on the HTTP version.

#### Scenario: HTTP/1.1 encodes as 11
- **WHEN** `Query` forwards a request whose `ProtoMajor` is 1 and `ProtoMinor` is 1
- **THEN** `X-Crowdsec-Appsec-Http-Version` is `11`

#### Scenario: HTTP/2 encodes as 20
- **WHEN** `Query` forwards a request whose `ProtoMajor` is 2 and `ProtoMinor` is 0
- **THEN** `X-Crowdsec-Appsec-Http-Version` is `20`

#### Scenario: HTTP/3 encodes as 30
- **WHEN** `Query` forwards a request whose `ProtoMajor` is 3 and `ProtoMinor` is 0
- **THEN** `X-Crowdsec-Appsec-Http-Version` is `30`

#### Scenario: ProtoMajor 0 omits the header
- **WHEN** `Query` forwards a request whose `ProtoMajor` is 0
- **THEN** `X-Crowdsec-Appsec-Http-Version` is absent
