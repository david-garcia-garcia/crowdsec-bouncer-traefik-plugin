## ADDED Requirements

### Requirement: Copied block defaults to no-store
`modsecurity.WriteBlock` SHALL set `Cache-Control: no-cache, no-store` on the client response before it copies the sidecar headers. A `Cache-Control` the sidecar sends SHALL replace that value. It MUST NOT add other cache directives (`private`, `max-age`, `must-revalidate`, `Pragma`).

#### Scenario: Sidecar block without Cache-Control gets no-store
- **WHEN** the sidecar answers HTTP 404 with no `Cache-Control`
- **THEN** the client receives HTTP 404 with `Cache-Control: no-cache, no-store`

#### Scenario: Sidecar Cache-Control is kept
- **WHEN** the sidecar answers HTTP 403 with `Cache-Control: max-age=60`
- **THEN** the client receives exactly one `Cache-Control` value, `max-age=60`
