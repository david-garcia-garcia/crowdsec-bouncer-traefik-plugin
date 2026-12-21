## MODIFIED Requirements

### Requirement: Eucaptcha verify POST uses the official verify URL and JSON fields
When the captcha provider is `eucaptcha` and a solver token is posted, the captcha challenge handler SHALL POST JSON to `https://api.eu-captcha.eu/v1/verify`. The request `Content-Type` SHALL be `application/json`. The JSON object SHALL include `sitekey` (configured site key), `secret` (configured secret), `client_ip` (the client address already passed into `Validate`), `client_token` (the posted solver token), and `client_user_agent` (the request User-Agent already passed into `Pass`). The request SHALL use the captcha client's existing HTTP client and `captchaSiteverifyHTTPTimeout`. The plugin MUST NOT log the secret.

#### Scenario: Verify URL is api.eu-captcha.eu /v1/verify
- **WHEN** the provider is `eucaptcha` and a solver POST has a non-empty token
- **AND** the client address passed into `Validate` is non-empty
- **THEN** the provider request URL is `https://api.eu-captcha.eu/v1/verify`
- **AND** the request `Content-Type` is `application/json`

#### Scenario: JSON body has the five necessary fields
- **WHEN** a solver POST reaches eucaptcha verify
- **AND** the client address passed into `Validate` is non-empty
- **THEN** the JSON object has `sitekey` equal to the configured site key
- **AND** `secret` equal to the configured secret
- **AND** `client_token` equal to the posted token
- **AND** `client_ip` equal to that address
- **AND** `client_user_agent` equal to the User-Agent passed into `Pass`
