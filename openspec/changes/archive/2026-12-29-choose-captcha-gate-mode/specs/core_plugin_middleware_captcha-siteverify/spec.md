# Spec Delta

## MODIFIED Requirements

### Requirement: Successful JSON siteverify issues gate cookie and redirect

When siteverify is JSON and the decoded body has `success` true, the captcha challenge handler SHALL remember the solve as `captchaGateMode` says (cookie `crowdsec_captcha_gate` in mode `cookie`) and respond `302 Found` to the request URL. That outcome SHALL match the existing lowercase `application/json` path. Cookie format and mode `ip` stay on `core_plugin_middleware_captcha-gate`.

#### Scenario: Mixed-case JSON success issues cookie and 302

- **WHEN** a solver POST reaches siteverify
- **AND** the provider responds with `Content-Type: Application/JSON` and body `{"success":true}`
- **THEN** the response status is 302
- **AND** in mode `cookie` the response sets `crowdsec_captcha_gate`
