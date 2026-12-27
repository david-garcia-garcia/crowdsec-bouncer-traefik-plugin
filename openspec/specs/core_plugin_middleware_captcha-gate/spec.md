## Purpose

After a captcha provider confirms a solve, the middleware SHALL remember grace in a signed browser cookie instead of the connection cache so grace survives without Redis/memory grace keys and can be scoped per browser.

## Requirements

### Requirement: Gate secret is dedicated and required when captcha is enabled
When `captchaEnabled` is true, the plugin SHALL require a non-empty gate HMAC secret from `CaptchaGateSecret` or `CaptchaGateSecretFile` (via existing variable resolution). The gate secret MUST NOT be derived from `CaptchaSecretKey` or the LAPI key. A subscriber leftover provider MUST NOT require a gate secret on that router.

#### Scenario: Enabled captcha without gate secret fails validation
- **WHEN** `captchaEnabled` is true
- **AND** gate secret resolves empty after file/env lookup
- **THEN** configuration validation rejects the middleware

#### Scenario: Subscriber leftover provider does not require gate secret
- **WHEN** `captchaEnabled` is false and leftover `captchaProvider` is set
- **AND** gate secret resolves empty
- **THEN** configuration validation does not fail from this rule

### Requirement: Bind-IP mode is configurable
The plugin SHALL expose `captchaGateBindIP` as a boolean defaulting to true. When true, the gate cookie payload SHALL include the client IP string chosen by `GetRemoteIP` and validation SHALL require an exact string match to the request's `remoteIP`. When false, validation SHALL ignore IP in the payload and only verify HMAC and expiry.

#### Scenario: Bind-IP rejects IP mismatch
- **WHEN** `captchaGateBindIP` is true
- **AND** the gate cookie payload IP differs from the request `remoteIP`
- **THEN** `Check` returns false

### Requirement: Successful solve sets signed gate cookie then redirects
On successful provider verify, the captcha handler SHALL set cookie `crowdsec_captcha_gate` with HttpOnly, Path=/, SameSite=Lax, MaxAge equal to captcha grace seconds, the Domain attribute that requirement "Gate cookie Domain comes from the configured list" selects or otherwise none, and Secure when the inbound-request scheme is `https`. The handler MUST NOT read `X-Forwarded-Proto` or `Request.TLS` to set Secure. The cookie value SHALL be `v1.<unix_issued>.<0|1>.<ip>.` plus base64url HMAC-SHA256 of the prefix (bind flag 1 with bound IP string, 0 with empty ip in cookie-only mode). Expiry SHALL be `issued + CaptchaGracePeriodSeconds` with up to 30 seconds clock skew on the low side. HMAC comparison SHALL use constant-time equality.

#### Scenario: Valid cookie passes Check within grace
- **WHEN** the browser presents, within the limit of requirement "Any presented gate cookie can pass within a limit", a gate cookie whose HMAC and expiry are valid
- **AND** bind-IP mode matches the request IP when enabled
- **THEN** `Check` returns true

#### Scenario: Missing or tampered cookie fails Check
- **WHEN** every presented gate cookie is malformed, expired, or HMAC-invalid, or none is presented
- **THEN** `Check` returns false

#### Scenario: Scheme https sets Secure
- **WHEN** provider verify succeeds
- **AND** the inbound-request scheme is `https`
- **THEN** the set `crowdsec_captcha_gate` cookie has Secure

#### Scenario: Scheme http omits Secure
- **WHEN** provider verify succeeds
- **AND** the inbound-request scheme is `http`
- **THEN** the set `crowdsec_captcha_gate` cookie does not have Secure

### Requirement: Captcha grace does not use cache
The captcha package MUST NOT read or write cache keys for grace. Leftover `{ip}_captcha` entries in cache MUST NOT cause `Check` to return true.

#### Scenario: Stale cache grace ignored
- **WHEN** cache contains `{remoteIP}_captcha` with legacy grace payload
- **AND** no valid gate cookie is present
- **THEN** `Check` returns false

### Requirement: Gate cookie Domain comes from the configured list
When a captcha is solved, the gate cookie `Domain` SHALL be the shortest entry of `bouncerCaptchaGateCookieDomains` that equals the request host or is a suffix of it after a dot. The comparison SHALL ignore case and the port. The list SHALL be the one of the router that serves the solve, also when the captcha is shared between routers, and MUST NOT be part of the captcha ownership key. Without a match, or when the `Host` header writes the host with a trailing dot, the cookie MUST NOT have a `Domain` attribute.

#### Scenario: Subdomain matches
- **WHEN** a captcha is solved on `App.Example.com:8443` and the list is `[example.com]`
- **THEN** the gate cookie has `Domain=example.com`

#### Scenario: Host equals the entry
- **WHEN** a captcha is solved on `example.com` and the list is `[example.com]`
- **THEN** the gate cookie has `Domain=example.com`

#### Scenario: Shortest entry wins
- **WHEN** a captcha is solved on `a.app.example.com` and the list is `[app.example.com, example.com]`
- **THEN** the gate cookie has `Domain=example.com`

#### Scenario: Suffix without a dot does not match
- **WHEN** a captcha is solved on `apiexample.com` and the list is `[example.com]`
- **THEN** the gate cookie has no `Domain` attribute

#### Scenario: Unlisted host
- **WHEN** a captcha is solved on `www.example.net` and the list is `[example.com, example.org]`
- **THEN** the gate cookie has no `Domain` attribute

#### Scenario: Host with a trailing dot
- **WHEN** a captcha is solved on `app.example.com.` and the list is `[example.com]`
- **THEN** the gate cookie has no `Domain` attribute

#### Scenario: Routers with a shared captcha keep their own list
- **WHEN** two routers use one captcha instance, one with the list `[example.com]` and the other with `[example.org]`
- **THEN** a captcha solved on `app.example.com` through the first sets `Domain=example.com`
- **AND** a captcha solved on `app.example.org` through the second sets `Domain=example.org`

#### Scenario: Empty list
- **WHEN** a captcha is solved and `bouncerCaptchaGateCookieDomains` is empty
- **THEN** the gate cookie has no `Domain` attribute

### Requirement: Any presented gate cookie can pass within a limit
`Check` SHALL return true when any of the first 10 cookies named `crowdsec_captcha_gate` in the request is valid, in the order the request carries them. It MUST NOT validate more than 10 gate cookies per call. Cookies with another name SHALL NOT count towards the limit.

#### Scenario: Invalid cookie before a valid one
- **WHEN** a request carries an invalid gate cookie followed by a valid one
- **THEN** `Check` returns true

#### Scenario: All cookies invalid
- **WHEN** a request carries several gate cookies and none is valid
- **THEN** `Check` returns false

#### Scenario: Tenth cookie is still checked
- **WHEN** a request carries nine invalid gate cookies followed by a valid one
- **THEN** `Check` returns true

#### Scenario: Eleventh cookie is not checked
- **WHEN** a request carries ten invalid gate cookies followed by a valid one
- **THEN** `Check` returns false

#### Scenario: Other cookies do not count
- **WHEN** a request carries twenty cookies with other names followed by one valid gate cookie
- **THEN** `Check` returns true
