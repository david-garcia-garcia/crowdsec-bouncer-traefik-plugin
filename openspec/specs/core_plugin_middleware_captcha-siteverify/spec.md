## Purpose

Owns how a captcha provider siteverify request is encoded (form or custom JSON) and posted (including `remoteip` from the already-resolved client address when non-empty), how the response is classified as JSON, and whether a successful solve issues the gate cookie and redirect. Transport failures, unusable answers (a status outside 2xx and 4xx, or a non-JSON Content-Type) and JSON-decode failures re-render the challenge at 200 and are logged at WARN, debounced. A 4xx JSON answer is a reject. Cookie format stays on `core_plugin_middleware_captcha-gate`. Routing after the cookie stays on `core_plugin_middleware_captcha-routing`.

## Requirements

### Requirement: Siteverify JSON is the media type before parameters

The plugin SHALL treat a provider siteverify response as JSON when the `Content-Type` media type before parameters equals `application/json` case-insensitively. A missing `Content-Type` or a media type that is not `application/json` SHALL NOT be treated as JSON. The plugin MUST NOT require the header to be lowercase and MUST NOT treat a leading substring such as `application/jsonp` as JSON.

#### Scenario: Mixed-case JSON Content-Type is accepted

- **WHEN** a solver POST reaches siteverify
- **AND** the provider responds with `Content-Type: Application/JSON` and body `{"success":true}`
- **THEN** the plugin treats the body as JSON

#### Scenario: JSON Content-Type with a parameter is accepted

- **WHEN** a solver POST reaches siteverify
- **AND** the provider responds with `Content-Type: application/json; charset=utf-8` and a JSON body
- **THEN** the plugin treats the body as JSON

#### Scenario: Missing or non-JSON Content-Type is not JSON

- **WHEN** a solver POST reaches siteverify
- **AND** the provider omits `Content-Type` or returns a media type other than `application/json`
- **THEN** the plugin does not treat the body as JSON
- **AND** the siteverify verifier returns an error naming the status and the Content-Type
- **AND** the solver receives the captcha challenge at 200 with no `crowdsec_captcha_gate` cookie

### Requirement: Successful JSON siteverify issues gate cookie and redirect

When siteverify is JSON and the decoded body has `success` true, the captcha challenge handler SHALL remember the solve as `captchaGateMode` says (cookie `crowdsec_captcha_gate` in mode `cookie`) and respond `302 Found` to the request URL. That outcome SHALL match the existing lowercase `application/json` path. Cookie format and mode `ip` stay on `core_plugin_middleware_captcha-gate`.

#### Scenario: Mixed-case JSON success issues cookie and 302

- **WHEN** a solver POST reaches siteverify
- **AND** the provider responds with `Content-Type: Application/JSON` and body `{"success":true}`
- **THEN** the response status is 302
- **AND** in mode `cookie` the response sets `crowdsec_captcha_gate`

### Requirement: Siteverify POST includes remoteip from the resolved client address

When the captcha challenge handler posts a solver token to the provider validate URL, the siteverify body SHALL include `secret`, `response`, and `remoteip`. `remoteip` SHALL be the `remoteIP` string already passed into that handler, which is `clientRequest.remoteIP` after `GetRemoteIP` succeeded and `ipAddr.String()` was written. The captcha package MUST NOT parse `X-Forwarded-For`, `X-Real-Ip`, or `RemoteAddr` to produce this field. Form and custom JSON encodings use the same three fields. The plugin MUST NOT send hCaptcha `sitekey` or Turnstile `idempotency_key`.

#### Scenario: Siteverify form includes remoteip

- **WHEN** a solver POST reaches siteverify
- **AND** the challenge handler was called with a resolved `remoteIP`
- **THEN** the provider request body includes `secret`, `response`, and `remoteip`
- **AND** `remoteip` equals that resolved `remoteIP`

#### Scenario: Captcha does not re-parse forwarded headers

- **WHEN** a solver POST reaches siteverify
- **THEN** captcha does not read `X-Forwarded-For`, `X-Real-Ip`, or `RemoteAddr` to build `remoteip`

### Requirement: Transport, unusable answer, and JSON decode failures re-render the challenge
When siteverify transport fails, the provider answers a status outside 2xx and 4xx, the answer Content-Type is not JSON, or JSON decode fails, the siteverify verifier SHALL return `(false, err)` and `Validate` SHALL surface that error return so the failure stays classified. A 5xx status SHALL be an error even when the body is JSON with `success` true. For a received answer, the error SHALL name the HTTP status and the `Content-Type` header value (`siteverify: status <code>, content type "<type>"`); a decode failure SHALL be `siteverify: decode response: <cause>`. The error MUST NOT contain the secret, the token, or the response body. The challenge handler SHALL log the error at WARN as `captcha:ServeHTTP:validate`, at most once every 5 seconds across the process, and SHALL write the captcha HTML at HTTP 200 with the boot script. It MUST NOT write HTTP 400 or 5xx. Empty token SHALL be `Validate` `None` and MUST NOT POST siteverify. A 2xx JSON `success:false` SHALL stay verifier Pass-false with no error and the same 200 challenge with boot. A 4xx JSON answer that decodes SHALL be verifier Pass-false with no error whatever `success` says, and SHALL NOT log `captcha:ServeHTTP:validate`. Cookie format stays on `core_plugin_middleware_captcha-gate`. Outcome names stay on `core_plugin_middleware_captcha-widget`.

#### Scenario: Transport error re-renders challenge at 200
- **WHEN** a solver POST reaches siteverify
- **AND** the provider request fails to send
- **THEN** the solver receives the captcha challenge at 200
- **AND** no `crowdsec_captcha_gate` cookie is set
- **AND** the response is not HTTP 400

#### Scenario: JSON decode error re-renders challenge at 200
- **WHEN** a solver POST reaches siteverify
- **AND** the provider responds with Siteverify JSON Content-Type and a body that is not JSON
- **THEN** the solver receives the captcha challenge at 200
- **AND** no `crowdsec_captcha_gate` cookie is set
- **AND** the response is not HTTP 400

#### Scenario: Error page or non-JSON answer is logged at WARN
- **WHEN** a solver POST reaches siteverify
- **AND** the provider responds with HTTP 500 `text/html`, HTTP 404 `text/plain`, HTTP 503 JSON, or HTTP 200 with a media type other than `application/json`
- **THEN** the solver receives the captcha challenge at 200
- **AND** no `crowdsec_captcha_gate` cookie is set
- **AND** a WARN `captcha:ServeHTTP:validate` line carries the status and Content-Type in `error`
- **AND** the line does not contain the secret, the token, or the response body

#### Scenario: Repeated provider failures log one WARN per 5 seconds
- **WHEN** three solver POSTs reach a siteverify that answers HTTP 502 `text/html` within 5 seconds
- **THEN** one WARN `captcha:ServeHTTP:validate` line is logged

#### Scenario: 4xx JSON answer is a reject
- **WHEN** a solver POST reaches siteverify
- **AND** the provider responds with HTTP 400 or 403, `application/json`, and a decodable body
- **THEN** `Validate` returns `Reject` with no error, even when the body has `success` true
- **AND** the solver receives the captcha challenge at 200 with no `crowdsec_captcha_gate` cookie
- **AND** no `captcha:ServeHTTP:validate` line is logged

#### Scenario: Empty token and success false stay 200 challenge
- **WHEN** a solver POST has an empty token, or siteverify JSON has `success` false
- **THEN** the solver receives the captcha challenge at 200
- **AND** no `crowdsec_captcha_gate` cookie is set

#### Scenario: Empty token does not POST siteverify
- **WHEN** the request is not a POST or the token field is empty
- **THEN** the plugin does not POST siteverify
- **AND** `Validate` returns `None`

### Requirement: Custom siteverify request body encoding
When the captcha provider is `custom` and `captchaCustomValidateBody` is `json`, siteverify SHALL POST `application/json` whose object has `secret` and `response` (the solver token) to the configured validate URL. When that knob is empty or `form`, or the provider is hcaptcha, recaptcha, or turnstile, siteverify SHALL POST `application/x-www-form-urlencoded` `secret` and `response`. Extra verify fields and headers stay out of scope except absorb-only `remoteip`. Reply classification, gate cookie, and 302 stay on the existing requirements in this spec.

#### Scenario: Custom json posts JSON secret and response
- **WHEN** the provider is `custom` and `captchaCustomValidateBody` is `json`
- **AND** a solver POST reaches siteverify
- **THEN** the provider request `Content-Type` is `application/json`
- **AND** the JSON object has `secret` and `response`

#### Scenario: Custom form or omit stays urlencoded
- **WHEN** the provider is `custom` and `captchaCustomValidateBody` is empty or `form`
- **AND** a solver POST reaches siteverify
- **THEN** the provider request is `application/x-www-form-urlencoded` with `secret` and `response`

#### Scenario: Built-in always urlencoded
- **WHEN** the provider is hcaptcha, recaptcha, or turnstile
- **AND** a solver POST reaches siteverify
- **THEN** the provider request is `application/x-www-form-urlencoded` with `secret` and `response`

#### Scenario: Custom json success still issues cookie and 302
- **WHEN** the provider is `custom` and `captchaCustomValidateBody` is `json`
- **AND** the provider responds with Siteverify JSON and `success` true
- **THEN** the response status is 302
- **AND** the response sets `crowdsec_captcha_gate`

### Requirement: Siteverify remoteip only when Validate is given an address
Siteverify SHALL include `remoteip` on both encodings only when Validate is given a non-empty client address. `Validate(r, remoteIP)` SHALL NOT invent that field when `remoteIP` is empty. The address owner is `GetRemoteIP` / `clientRequest.remoteIP` already on the captcha challenge handler. Captcha MUST NOT re-parse forwarded headers.

#### Scenario: Validate with empty address omits remoteip
- **WHEN** Validate is given an empty client address
- **THEN** the siteverify body has `secret` and `response` and no `remoteip`

#### Scenario: Address on Validate includes remoteip when non-empty
- **WHEN** Validate is given a non-empty client address
- **THEN** both form and json siteverify bodies include `remoteip` with that address
