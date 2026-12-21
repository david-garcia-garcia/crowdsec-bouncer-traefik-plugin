## Purpose

Holds one inbound HTTP request together with the client address GetRemoteIP already chose, the client-facing scheme token the constructor derived (the captcha gate and the AppSec cookie relay read it to set Secure), and the origin-form request URI AppSec forwards as `X-Crowdsec-Appsec-Uri`.

## Requirements

### Requirement: Inbound request cluster lives in package clientrequest
The plugin SHALL own one inbound request plus the client address `pkg/ip.GetRemoteIP` already chose plus the scheme token in `package clientrequest`. The exported type SHALL be `Request`. Callers SHALL keep the parameter name `req`. The package MUST NOT import `pkg/bouncer`, `pkg/captcha`, or `pkg/appsec`. Scopes, remediation origin, and captcha state MUST NOT live on this type. The type MUST NOT parse `RemoteAddr` or walk forwarded hops. The parsed address (`IPAddr`), its family (`IPType`, `ip.FamilyOfIP` of that address), and `IPAddrString` SHALL be constructor snapshots exposed by getters. `IPAddrString` is that same address as text. Callers MUST NOT assign them after construction. When the parsed address is non-nil, `IPAddrString` SHALL be `ipAddr.String()`. When it is nil, `IPAddrString` SHALL stay the raw extract `GetRemoteIP` returned.

#### Scenario: Bouncer constructs after GetRemoteIP
- **WHEN** `ServeHTTP` has a client address from `GetRemoteIP`
- **THEN** it builds one `clientrequest.Request` from that address and the live `*http.Request`
- **AND** captcha and AppSec receive that value instead of a bare `*http.Request` plus a parallel IP string

### Requirement: Constructor owns the scheme token
When the constructor builds `Request`, it SHALL set scheme as follows. If `X-Forwarded-Proto`, trimmed, matches the whole value `http` or `https` case-insensitively, that token (as `http` or `https`) is the scheme. No comma split. Otherwise scheme SHALL be `https` when `Request.TLS` is non-nil, else `http`. The constructor MUST NOT treat `wss`, empty, `https,http`, `Forwarded`, `Front-End-Https`, `X-Forwarded-Protocol`, `X-Scheme`, or `URL.Scheme` as a set proto. Callers MUST NOT assign scheme after construction. The constructor MUST NOT re-check `forwardedHeadersTrustedIps` or `ForwardedHeadersInsecure`.

#### Scenario: Forwarded https without TLS is https
- **WHEN** `X-Forwarded-Proto` is `https` (any case, optional surrounding space)
- **AND** `Request.TLS` is nil
- **THEN** scheme is `https`

#### Scenario: Explicit proto http with TLS is http
- **WHEN** `X-Forwarded-Proto` is `http` (any case, optional surrounding space)
- **AND** `Request.TLS` is set
- **THEN** scheme is `http`

#### Scenario: TLS fallback when proto is not a set token
- **WHEN** `X-Forwarded-Proto` is `wss`, empty, `https,http`, or absent
- **AND** `Request.TLS` is set
- **THEN** scheme is `https`

#### Scenario: HTTP fallback when proto is not a set token and TLS is nil
- **WHEN** `X-Forwarded-Proto` is `wss`, empty, `https,http`, or absent
- **AND** `Request.TLS` is nil
- **THEN** scheme is `http`

#### Scenario: URL.Scheme is not a set proto
- **WHEN** `URL.Scheme` is `https`
- **AND** `X-Forwarded-Proto` is absent
- **AND** `Request.TLS` is nil
- **THEN** scheme is `http`

### Requirement: Live request is not rewritten
The constructor MUST NOT write scheme onto the live `*http.Request` that Traefik and next still hold.

#### Scenario: URL.Scheme stays as Traefik left it
- **WHEN** the constructor runs on a request whose `URL.Scheme` is empty
- **THEN** that `URL.Scheme` is still empty afterwards

### Requirement: Origin-form request URI is a constructor snapshot
`Request` SHALL expose the origin-form request URI captured by the constructor: the escaped path from `URL` (a valid encoded spelling of the path is kept), `/` when the path is empty, plus `?` and the raw query when the query is non-empty. It MUST NOT include `URL.Scheme`, `URL.Host`, `Request.Host`, or the scheme token. Later edits to `URL` MUST NOT change it.

#### Scenario: Origin-form request
- **WHEN** the request target is `/foo?q=1`
- **THEN** the origin-form URI is `/foo?q=1`

#### Scenario: Absolute-form request drops scheme and host
- **WHEN** `URL.Scheme` is `http`, `URL.Host` is `url.example`, and `Request.Host` is `req.example`
- **AND** the path is `/foo` with query `q=1`
- **THEN** the origin-form URI is `/foo?q=1`

#### Scenario: Empty path is a slash
- **WHEN** the path is empty and the query is `q=1`
- **THEN** the origin-form URI is `/?q=1`

#### Scenario: Encoded path keeps its spelling
- **WHEN** the path was sent as `/a%2Fb`
- **THEN** the origin-form URI is `/a%2Fb`

#### Scenario: Snapshot ignores later URL edits
- **WHEN** a caller changes `URL.Path` after the constructor ran
- **THEN** the origin-form URI still has the path the constructor saw
