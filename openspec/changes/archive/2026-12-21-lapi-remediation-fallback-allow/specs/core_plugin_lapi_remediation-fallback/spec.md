## MODIFIED Requirements

### Requirement: Only types other than ban and captcha follow the fallback
LAPI types `ban` and `captcha` SHALL store and apply as ban (`t`) and captcha (`c`) whatever `lapiRemediationFallback` says. Every other type SHALL follow `lapiRemediationFallback`. No type name SHALL be special-cased: `whitelist`, `allow`, `throttle`, and `challenge` MUST all follow the same knob, and none of them SHALL lift a ban held by another decision.

#### Scenario: Ban ignores the knob
- **WHEN** `lapiRemediationFallback` is `ignore` and a stream New Ip decision has type `ban`
- **THEN** the Ip slot kind is ban (`t`)

#### Scenario: Whitelist type is not an allow
- **WHEN** `lapiRemediationFallback` is `ignore`, an Ip slot holds a ban, and a stream New decision of type `whitelist` arrives for the same Ip
- **THEN** the Ip slot kind is still ban (`t`)

#### Scenario: Allow type follows the ban fallback
- **WHEN** `lapiRemediationFallback` is `ban` and a stream New Ip decision has type `allow`
- **THEN** the Ip slot kind is ban (`t`)

#### Scenario: Allow type follows the captcha fallback
- **WHEN** `lapiRemediationFallback` is `captcha` and a stream New Ip decision has type `allow`
- **THEN** the Ip slot kind is captcha (`c`)

#### Scenario: Allow type is not stored under ignore
- **WHEN** `lapiRemediationFallback` is `ignore` and a stream New Ip decision has type `allow`
- **THEN** that Ip slot is absent after PublishTick

#### Scenario: Allow delete under ignore keeps a ban
- **WHEN** `lapiRemediationFallback` is `ignore`, an Ip slot holds a ban, and a later stream poll has only a Deleted row of type `allow` for that Ip
- **THEN** the Ip slot kind is still ban (`t`)

#### Scenario: Live allow follows the fallback
- **WHEN** live returns only a decision of type `allow`
- **THEN** the result kind is ban (`t`) under `ban`, captcha (`c`) under `captcha`, and no-remediation (`f`) under `ignore`
