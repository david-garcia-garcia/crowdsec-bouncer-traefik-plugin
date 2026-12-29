# Spec Delta

## MODIFIED Requirements

### Requirement: ServeHTTP render, retry, and omit-boot
On `Pass`, the challenge handler SHALL remember the solve as `captchaGateMode` says (mint `crowdsec_captcha_gate` in mode `cookie`), set the remediation header to the caller-supplied solved value when configured, and respond `302 Found` to the request URL. On `None` or error, it SHALL render the challenge with the boot script and set the remediation header to the caller-supplied challenge-page value when configured. On `Reject` when the widget allows retry, it SHALL render the challenge with the boot script and the same caller-supplied header value. On `Reject` when the widget does not allow retry, it SHALL render the same page with the boot script omitted and the same caller-supplied header value. ServeHTTP MUST NOT hard-code `captcha` or `solved-captcha` as the challenge-page value, and MUST NOT hold a solved value of its own. ServeHTTP MUST NOT import plugin origins or the closed reason table.

#### Scenario: Pass still mints the gate and redirects
- **WHEN** `Validate` returns `Pass`
- **THEN** the response status is 302
- **AND** in mode `cookie` the response sets `crowdsec_captcha_gate`

#### Scenario: Pass header is a=captcha,r=solved
- **WHEN** `Validate` returns `Pass`
- **AND** the remediation header name is configured and the caller supplies `a=captcha,r=solved`
- **THEN** that header value is `a=captcha,r=solved`

#### Scenario: Checkbox reject re-renders with boot
- **WHEN** `Validate` returns `Reject`
- **AND** the widget allows retry
- **THEN** the solver receives the captcha challenge at 200
- **AND** the boot script is present

#### Scenario: Score reject omits the boot script
- **WHEN** `Validate` returns `Reject`
- **AND** the widget does not allow retry
- **THEN** the solver receives the captcha challenge at 200
- **AND** the boot script is omitted

#### Scenario: None or error renders with boot
- **WHEN** `Validate` returns `None` or an error
- **THEN** the solver receives the captcha challenge at 200
- **AND** the boot script is present
- **AND** no `crowdsec_captcha_gate` cookie is set
