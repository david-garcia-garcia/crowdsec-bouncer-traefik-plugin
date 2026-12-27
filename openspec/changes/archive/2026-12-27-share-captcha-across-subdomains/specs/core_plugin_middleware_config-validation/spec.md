# Spec Delta

## ADDED Requirements

### Requirement: Captcha gate cookie domains are validated on the owner
When `captchaEnabled` is true, `ValidateParams` SHALL trim and lower-case each `captchaGateCookieDomains` entry, and SHALL return an error naming `CaptchaGateCookieDomains` for an entry that is then blank, has no dot, starts or ends with a dot, is an IP address, or is not a valid cookie domain (scheme, port, path, wildcard, comma, underscore or non-ASCII character). An empty list SHALL pass. When `captchaEnabled` is false, the setting SHALL be ignored.

#### Scenario: Valid list passes
- **WHEN** `captchaEnabled` is true and the list is `[example.com, " App.Example.ORG "]`
- **THEN** `ValidateParams` returns no error

#### Scenario: Empty or omitted list passes
- **WHEN** `captchaEnabled` is true and `captchaGateCookieDomains` is empty or omitted
- **THEN** `ValidateParams` returns no error

#### Scenario: Blank entry fails
- **WHEN** `captchaEnabled` is true and the list has the entry `""` or `"  "`
- **THEN** `ValidateParams` returns an error that names `CaptchaGateCookieDomains`

#### Scenario: Entry without a dot fails
- **WHEN** `captchaEnabled` is true and the list has the entry `localhost`
- **THEN** `ValidateParams` returns an error that names `CaptchaGateCookieDomains`

#### Scenario: Leading or trailing dot fails
- **WHEN** `captchaEnabled` is true and the list has the entry `.example.com` or `example.com.`
- **THEN** `ValidateParams` returns an error that names `CaptchaGateCookieDomains`

#### Scenario: IP address fails
- **WHEN** `captchaEnabled` is true and the list has the entry `192.0.2.1` or `2001:db8::1`
- **THEN** `ValidateParams` returns an error that names `CaptchaGateCookieDomains`

#### Scenario: Value that is not a bare domain fails
- **WHEN** `captchaEnabled` is true and the list has the entry `https://example.com`, `example.com:443`, `example.com/app`, `*.example.com`, `example.com,example.org`, `my_app.example.com` or `españa.example`
- **THEN** `ValidateParams` returns an error that names `CaptchaGateCookieDomains`

#### Scenario: Subscriber leftover is ignored
- **WHEN** `captchaEnabled` is false and the list has the entry `localhost`
- **THEN** `ValidateParams` does not fail from this rule
