## MODIFIED Requirements

### Requirement: Solved-form redirect does not remint or re-verify
The Check-true form-POST redirect SHALL set the configured remediation header to the caller-supplied solved value when that header name is configured: `a=captcha,r=solved`, plus the leg members (`core_plugin_middleware_bouncer`). It MUST NOT remint the gate cookie. It MUST NOT call the captcha provider. First-solve cookie mint and 302 stay on the captcha challenge handler.

#### Scenario: Check-true form POST keeps the existing cookie
- **WHEN** a captcha-form POST is redirected because `Check` is true
- **THEN** the response is `302 Found`
- **AND** no new gate cookie is issued
- **AND** the provider siteverify endpoint is not called

#### Scenario: Check-true form POST header is a=captcha,r=solved
- **WHEN** a captcha-form POST is redirected because `Check` is true
- **AND** the remediation header name is configured
- **THEN** that header value starts with `a=captcha,r=solved`
