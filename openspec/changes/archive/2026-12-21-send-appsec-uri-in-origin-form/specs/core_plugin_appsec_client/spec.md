## ADDED Requirements

### Requirement: AppSec URI is the inbound-request origin-form URI
`Query` SHALL take the inbound request value instead of a parallel IP string plus a bare `*http.Request`. `Query` SHALL set `X-Crowdsec-Appsec-Uri` to that value's origin-form request URI: the escaped path plus `?` and the raw query when a query is present. That header MUST NOT carry a scheme or a host, whatever form the inbound request target had. `Query` MUST NOT set that header from `URL.String()`. `X-Crowdsec-Appsec-Host` SHALL remain `Request.Host`.

#### Scenario: Origin-form request keeps path and query
- **WHEN** `Query` forwards a request for `/foo?q=1` whose inbound-request scheme is `https`
- **THEN** `X-Crowdsec-Appsec-Uri` is `/foo?q=1`

#### Scenario: Absolute-form request drops scheme and host
- **WHEN** `Query` forwards an HTTP/1.1 request whose target was `http://app.example/foo?q=1`
- **THEN** `X-Crowdsec-Appsec-Uri` is `/foo?q=1`

#### Scenario: HTTP/2 request is origin-form
- **WHEN** `Query` forwards an HTTP/2 request whose `:path` is `/foo?q=1`
- **THEN** `X-Crowdsec-Appsec-Uri` is `/foo?q=1`

#### Scenario: Encoded path is kept
- **WHEN** `Query` forwards a request whose path was sent as `/a%2Fb`
- **THEN** `X-Crowdsec-Appsec-Uri` is `/a%2Fb`

#### Scenario: Host header stays Request.Host
- **WHEN** `Query` forwards a request
- **THEN** `X-Crowdsec-Appsec-Host` equals `Request.Host`

## REMOVED Requirements

### Requirement: AppSec URI is the inbound-request absolute URL
**Reason**: CrowdSec v1.8.3 drops every AppSec request whose `X-Crowdsec-Appsec-Uri` carries a scheme (`malformed_uri`). Replaced by "AppSec URI is the inbound-request origin-form URI".
**Migration**: None for operators. The `Secure` flag CrowdSec derived from the absolute URI scheme is added by the bouncer on relay (`core_plugin_appsec_bot-detection`, "Challenge is relayed to the client").
