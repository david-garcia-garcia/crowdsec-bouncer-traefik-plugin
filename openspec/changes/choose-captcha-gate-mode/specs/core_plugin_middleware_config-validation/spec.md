# Spec Delta

## ADDED Requirements

### Requirement: Captcha gate mode validates only its own settings
When `captchaEnabled` is true, `ValidateParams` SHALL reject a `captchaGateMode` other than `cookie` or `ip` with an error that names `CaptchaGateMode`. In mode `ip` it SHALL reject a blank `captchaRedisHost` and an unreadable `captchaRedisPasswordFile`, and SHALL accept an empty password. In mode `cookie` it MUST NOT check `captchaRedis*`. An empty `captchaGateMode` SHALL mean `cookie`. The defaults SHALL be `cookie` and `redis:6379`.

#### Scenario: Unknown mode
- **WHEN** `captchaEnabled` is true and `captchaGateMode` is `redis`
- **THEN** `ValidateParams` returns an error that names `CaptchaGateMode`

#### Scenario: Mode ip without a host
- **WHEN** `captchaGateMode` is `ip` and `captchaRedisHost` is blank
- **THEN** `ValidateParams` returns an error that names `CaptchaRedisHost`

#### Scenario: Mode cookie with Redis leftovers
- **WHEN** `captchaGateMode` is `cookie` and `captchaRedisPasswordFile` names a path that does not exist
- **THEN** `ValidateParams` returns no error from this rule
