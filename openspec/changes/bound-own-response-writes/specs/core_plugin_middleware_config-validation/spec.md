## ADDED Requirements

### Requirement: The response write timeout is a positive duration
`Config` SHALL expose `BouncerResponseWriteTimeout` (`bouncerResponseWriteTimeout`) as a Go duration string. `CreateConfig` and `configuration.New` SHALL default it to `30s`. `ValidateParams` SHALL reject a value that does not parse or is 0 or negative, with an error that starts with `BouncerResponseWriteTimeout: `; there is no value that disables the deadline. Each router uses its own value.

#### Scenario: Default is thirty seconds
- **WHEN** the operator omits `bouncerResponseWriteTimeout`
- **THEN** `CreateConfig` leaves it at `30s`
- **AND** `ValidateParams` returns no error

#### Scenario: Zero is invalid
- **WHEN** `bouncerResponseWriteTimeout` is `0s`
- **THEN** `ValidateParams` returns an error that starts with `BouncerResponseWriteTimeout: `
