## ADDED Requirements

### Requirement: Solve redirect stays on the same origin
When `Validate` returns `Pass`, ServeHTTP SHALL answer `302 Found` to the path and query of the request. `Location` SHALL start with exactly one `/` and MUST NOT carry a scheme or a host, whatever form the request target had.

#### Scenario: Ordinary path keeps its spelling and query
- **WHEN** a solve is accepted on `/a%2Fb?x=1`
- **THEN** `Location` is `/a%2Fb?x=1`

#### Scenario: Double-slash path does not name another host
- **WHEN** a solve is accepted on `//evil.example/x`
- **THEN** `Location` is `/evil.example/x`

#### Scenario: Absolute-form target does not carry its host
- **WHEN** a solve is accepted on `http://evil.example/x?a=1`
- **THEN** `Location` is `/x?a=1`
