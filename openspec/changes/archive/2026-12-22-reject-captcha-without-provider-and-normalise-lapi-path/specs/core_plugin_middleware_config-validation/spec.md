## ADDED Requirements

### Requirement: Enabled captcha requires a provider
When `captchaEnabled` is true, `ValidateParams` SHALL reject an empty `captchaProvider` in every `lapiMode` with `CaptchaProvider: cannot be empty when CaptchaEnabled is true`, before it checks the captcha keys. `New` SHALL then return a nil handler and that error. When `captchaEnabled` is false, an empty `captchaProvider` SHALL pass.

#### Scenario: Enabled captcha without a provider fails
- **WHEN** `captchaEnabled` is true and `captchaProvider` is empty
- **THEN** `ValidateParams` returns `CaptchaProvider: cannot be empty when CaptchaEnabled is true`
- **AND** `New` returns a nil handler

#### Scenario: Disabled captcha without a provider passes
- **WHEN** `captchaEnabled` is false and `captchaProvider` is empty
- **THEN** `ValidateParams` returns no error from the captcha checks
