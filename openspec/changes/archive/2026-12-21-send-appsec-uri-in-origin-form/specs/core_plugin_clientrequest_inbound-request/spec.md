## ADDED Requirements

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

## REMOVED Requirements

### Requirement: Absolute client-facing URL uses constructor scheme
**Reason**: Its only consumer was `X-Crowdsec-Appsec-Uri`, which carries the origin-form URI. Replaced by "Origin-form request URI is a constructor snapshot".
**Migration**: Read the origin-form URI for the request target and the scheme token for the client-facing scheme.
