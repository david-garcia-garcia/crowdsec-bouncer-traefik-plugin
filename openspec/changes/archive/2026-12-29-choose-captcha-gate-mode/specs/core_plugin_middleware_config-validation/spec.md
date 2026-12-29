# Spec Delta

## MODIFIED Requirements

### Requirement: Provider set requires a loadable captcha template
When `captchaEnabled` is true, `ValidateParams` MUST NOT fail `New` because `CaptchaFilePath` is empty or `GetTemplate` fails for that path. Site key and secret, and in `captchaGateMode` `cookie` the gate secret, stay required when a captcha provider is set. The captcha owner SHALL emit one WARN `crowdsec captcha template unavailable` when the captcha file is empty (`reason` `empty`) or not loadable (`reason` `unloadable`), succeed, and leave the client not valid so a captcha remediation uses the ban path. The plugin MUST NOT invent a bundled default captcha template. Bounce-only (`captchaEnabled` false) MUST NOT read unused default `/captcha.html` and MUST NOT emit this WARN.

#### Scenario: Provider set with empty captcha path
- **WHEN** `captchaEnabled` is true, `captchaProvider` is set, site, secret, and gate resolve non-empty, and `CaptchaFilePath` is empty
- **THEN** `ValidateParams` returns no error from the captcha template
- **AND** `New` returns a handler
- **AND** the log contains WARN `crowdsec captcha template unavailable` with `reason` `empty`

#### Scenario: Provider set with unreadable captcha path
- **WHEN** `captchaEnabled` is true, `captchaProvider` is set, and `CaptchaFilePath` names a missing or unparseable file
- **THEN** `ValidateParams` returns no error from the captcha template
- **AND** `New` returns a handler
- **AND** the log contains WARN `crowdsec captcha template unavailable` with `reason` `unloadable`

#### Scenario: Empty ban path still accepted
- **WHEN** `captchaEnabled` is true, `captchaProvider` is set, captcha path is loadable, and `BouncerBanFilePath` is empty
- **THEN** `ValidateParams` returns no error from the ban template

#### Scenario: Client.New succeeds with Valid false
- **WHEN** `Client.New` is called with a non-empty provider and an empty or unreadable captcha template path
- **THEN** `Client.New` returns no error
- **AND** the client is not valid
- **AND** the log contains WARN `crowdsec captcha template unavailable`

#### Scenario: New returns a handler on empty captcha path
- **WHEN** `New` is called with `captchaEnabled` true, `captchaProvider` set, site, secret, and gate set, and empty `CaptchaFilePath`
- **THEN** `New` returns a handler
- **AND** a captcha remediation uses the ban path

#### Scenario: Bounce-only unused default is not warned
- **WHEN** `captchaEnabled` is false, `bouncerEnabled` is true, and leftover `CaptchaFilePath` is `/captcha.html`
- **THEN** `ValidateParams` returns no error from the captcha template
- **AND** the log MUST NOT contain WARN `crowdsec captcha template unavailable`

## ADDED Requirements

### Requirement: Captcha gate mode validates only its own settings
When `captchaEnabled` is true, `ValidateParams` SHALL reject a `captchaGateMode` other than `cookie` or `ip` with an error that names `CaptchaGateMode`. In mode `ip` it SHALL reject a blank `captchaRedisHost`, an unreadable `captchaRedisPasswordFile`, a `captchaRedisFailureAction` or `captchaRedisBackOffAction` other than `captcha`, `passthrough` or `ban`, and a negative `captchaRedisUnhealthyBackOffPeriodSecs`, and SHALL accept an empty password. In mode `cookie` it MUST NOT check `captchaRedis*`. An empty `captchaGateMode` SHALL mean `cookie`. The defaults SHALL be `cookie`, `redis:6379`, `captcha` for both actions, and 10 seconds.

#### Scenario: Unknown mode
- **WHEN** `captchaEnabled` is true and `captchaGateMode` is `redis`
- **THEN** `ValidateParams` returns an error that names `CaptchaGateMode`

#### Scenario: Mode ip without a host
- **WHEN** `captchaGateMode` is `ip` and `captchaRedisHost` is blank
- **THEN** `ValidateParams` returns an error that names `CaptchaRedisHost`

#### Scenario: Mode cookie with Redis leftovers
- **WHEN** `captchaGateMode` is `cookie` and `captchaRedisPasswordFile` names a path that does not exist
- **THEN** `ValidateParams` returns no error from this rule
