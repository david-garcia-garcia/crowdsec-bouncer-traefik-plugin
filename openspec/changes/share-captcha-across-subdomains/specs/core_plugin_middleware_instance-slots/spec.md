# Spec Delta

## MODIFIED Requirements

### Requirement: Empty captcha instance name fills only when owned
When `captchaEnabled` is true and the trimmed `captchaInstanceName` is empty, `Prepare` SHALL set the instance name to this middleware's Traefik name. When `captchaEnabled` is false, an empty name SHALL stay empty. The ownership Open key SHALL be the middleware name plus instance-owned captcha knobs (provider, keys, files, timeouts, template, gate, normalized gate cookie domains, custom paths, and the recaptcha-enterprise knobs: key type, project id, API key, action, min score) plus `logLevel` and `logFormat`. Slot name, `bouncerEnabled`, failure actions, and the remediation header MUST NOT be in that key. `captchaGateCookieDomains` lists that differ only in case, surrounding spaces, order, or duplicates SHALL give the same key, and an empty list SHALL give the key of a configuration without the setting.

#### Scenario: Owner omit fills to Traefik name
- **WHEN** `captchaEnabled` is true and `captchaInstanceName` is omitted
- **AND** the Traefik middleware name is `cs-owner`
- **THEN** the published captcha alias is `alias:captcha:cs-owner`

#### Scenario: Subscriber omit does not fill
- **WHEN** `captchaEnabled` is false, `bouncerEnabled` is true, and `captchaInstanceName` is omitted
- **THEN** the name stays empty
- **AND** the middleware does not Watch captcha

#### Scenario: Enterprise knob change reclaims
- **WHEN** an owner changes `captchaEnterpriseMinScore` (or another enterprise knob) and `New` runs again
- **THEN** captcha Open uses a different ownership key
- **AND** a new captcha client is created

#### Scenario: Log config change reclaims
- **WHEN** an owner changes `logLevel` or `logFormat` and `New` runs again
- **THEN** captcha Open uses a different ownership key
- **AND** a new captcha client is created

#### Scenario: Gate cookie domain change reclaims
- **WHEN** an owner adds or removes a domain in `captchaGateCookieDomains` and `New` runs again
- **THEN** captcha Open uses a different ownership key
- **AND** a new captcha client is created

#### Scenario: Equivalent gate cookie domain lists share a key
- **WHEN** one configuration has `[example.com, example.org]` and another, otherwise equal, has `[Example.ORG, example.com, example.com]`
- **THEN** both give the same ownership key
