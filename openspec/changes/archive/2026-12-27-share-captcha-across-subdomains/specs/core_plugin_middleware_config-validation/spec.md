# Spec Delta

## ADDED Requirements

### Requirement: Captcha gate cookie domains are validated
`ValidateParams` SHALL trim and lower-case each `bouncerCaptchaGateCookieDomains` entry, and SHALL return an error naming `BouncerCaptchaGateCookieDomains` for an entry that is then blank, has no dot, starts or ends with a dot, is an IP address, or is not a valid cookie domain (scheme, port, path, wildcard, comma, underscore or non-ASCII character). An empty list SHALL pass. The check SHALL run whatever the value of `captchaEnabled`.

#### Scenario: Valid list passes
- **WHEN** the list is `[example.com, " App.Example.ORG "]`
- **THEN** `ValidateParams` returns no error

#### Scenario: Empty or omitted list passes
- **WHEN** `bouncerCaptchaGateCookieDomains` is empty or omitted
- **THEN** `ValidateParams` returns no error

#### Scenario: Blank entry fails
- **WHEN** the list has the entry `""` or `"  "`
- **THEN** `ValidateParams` returns an error that names `BouncerCaptchaGateCookieDomains`

#### Scenario: Entry without a dot fails
- **WHEN** the list has the entry `localhost`
- **THEN** `ValidateParams` returns an error that names `BouncerCaptchaGateCookieDomains`

#### Scenario: Leading or trailing dot fails
- **WHEN** the list has the entry `.example.com` or `example.com.`
- **THEN** `ValidateParams` returns an error that names `BouncerCaptchaGateCookieDomains`

#### Scenario: IP address fails
- **WHEN** the list has the entry `192.0.2.1` or `2001:db8::1`
- **THEN** `ValidateParams` returns an error that names `BouncerCaptchaGateCookieDomains`

#### Scenario: Value that is not a bare domain fails
- **WHEN** the list has the entry `https://example.com`, `example.com:443`, `example.com/app`, `*.example.com`, `example.com,example.org`, `my_app.example.com` or `españa.example`
- **THEN** `ValidateParams` returns an error that names `BouncerCaptchaGateCookieDomains`

#### Scenario: Router that uses a shared captcha is checked too
- **WHEN** `captchaEnabled` is false and the list has the entry `localhost`
- **THEN** `ValidateParams` returns an error that names `BouncerCaptchaGateCookieDomains`
