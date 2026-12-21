## REMOVED Requirements

### Requirement: Independent HTTP timeout knobs
**Reason**: The HTTP timeouts are Go durations with per-leg defaults and a separate LAPI stream timeout.
**Migration**: See "HTTP timeouts are per-leg Go durations": `lapiHttpTimeoutSeconds` -> `lapiHttpTimeout`, `appsecHttpTimeoutSeconds` -> `appsecHttpTimeout`, `captchaSiteverifyHttpTimeoutSeconds` -> `captchaSiteverifyHttpTimeout`, `modsecHttpTimeoutSeconds` -> `modsecHttpTimeout`, new `lapiStreamTimeout`.

### Requirement: WAF body read timeouts are per leg and at least 1
**Reason**: The body read timeouts are Go durations.
**Migration**: See "WAF body read timeouts are per leg and positive durations": `appsecBodyReadTimeoutSeconds` -> `appsecBodyReadTimeout`, `modsecBodyReadTimeoutSeconds` -> `modsecBodyReadTimeout`.

## ADDED Requirements

### Requirement: HTTP timeouts are per-leg Go durations
`Config` SHALL expose, as strings holding Go durations (`time.ParseDuration`), `AppsecHTTPTimeout` (`appsecHttpTimeout`), `ModsecHTTPTimeout` (`modsecHttpTimeout`), `LapiHTTPTimeout` (`lapiHttpTimeout`), `LapiStreamTimeout` (`lapiStreamTimeout`), and `CaptchaSiteverifyHTTPTimeout` (`captchaSiteverifyHttpTimeout`). `CreateConfig` and `configuration.New` SHALL default them to `2s`, `10s`, `2s`, `60s`, and `10s`. `ValidateParams` SHALL parse each one after trimming spaces and SHALL reject a value that does not parse (a bare number without a unit included) or that is 0 or negative; the error SHALL start with the Go field name (for example `LapiHTTPTimeout: `). The legs SHALL read the parsed values through the same parser. `Config` MUST NOT expose `HTTPTimeoutSeconds`, `httpTimeoutSeconds`, or `EffectiveHTTPTimeoutSeconds`. Setting one timeout MUST NOT move the others. An omitted AppSec scheme or key MAY still copy from LAPI when AppSec is owned; the AppSec timeout MUST NOT copy.

#### Scenario: Defaults
- **WHEN** the operator omits all five timeout keys
- **THEN** `CreateConfig` leaves them at `2s` (AppSec), `10s` (ModSec), `2s` (LAPI), `60s` (LAPI stream), and `10s` (captcha)
- **AND** `ValidateParams` returns no error

#### Scenario: Sub-second values are accepted
- **WHEN** `appsecHttpTimeout` is `500ms` and `lapiHttpTimeout` is `1.5s`
- **THEN** `ValidateParams` returns no error
- **AND** the AppSec timeout is 500 milliseconds and the LAPI timeout is 1.5 seconds

#### Scenario: Zero, negative and unparsable values are invalid
- **WHEN** `lapiHttpTimeout` is `0s`, `-1s`, `2` or `soon`
- **THEN** `ValidateParams` returns an error that starts with `LapiHTTPTimeout: `

#### Scenario: Each key is validated
- **WHEN** only `lapiStreamTimeout` is `0`
- **THEN** `ValidateParams` returns an error that starts with `LapiStreamTimeout: `

#### Scenario: One knob does not move the others
- **WHEN** `lapiHttpTimeout` is `5s` and `appsecHttpTimeout` and `lapiStreamTimeout` are omitted
- **THEN** the LAPI timeout is 5 seconds, the AppSec timeout stays 2 seconds and the LAPI stream timeout stays 60 seconds

### Requirement: WAF body read timeouts are per leg and positive durations
`Config` SHALL expose `AppsecBodyReadTimeout` (`appsecBodyReadTimeout`) and `ModsecBodyReadTimeout` (`modsecBodyReadTimeout`), as strings holding Go durations. `CreateConfig` and `configuration.New` SHALL default each to `30s`. `ValidateParams` SHALL reject either one when it does not parse or is 0 or negative, with an error that starts with the Go field name; there is no value that disables the deadline. There SHALL be no shared, unprefixed body read timeout key. Setting one MUST NOT move the other.

#### Scenario: Body read defaults are thirty seconds
- **WHEN** the operator omits both keys
- **THEN** `CreateConfig` leaves each knob at `30s`
- **AND** `ValidateParams` returns no error

#### Scenario: Zero body read timeout is invalid
- **WHEN** `modsecBodyReadTimeout` is `0s`
- **THEN** `ValidateParams` returns an error that starts with `ModsecBodyReadTimeout: `

#### Scenario: One body read knob does not move the other
- **WHEN** `appsecBodyReadTimeout` is `5s` and `modsecBodyReadTimeout` is omitted
- **THEN** the AppSec body read timeout is 5 seconds and the ModSec one stays 30 seconds

### Requirement: Removed timeout keys stop the router
`Config` SHALL collect every configuration key that matches no field in one map tagged `mapstructure:",remain"` (json `-`), which Traefik's plugin decoder fills. That map MUST NOT enter any leg identity, log or config echo. `ValidateParams` SHALL return an error when the map holds, compared case-insensitively, any of `appsecHttpTimeoutSeconds`, `modsecHttpTimeoutSeconds`, `lapiHttpTimeoutSeconds`, `captchaSiteverifyHttpTimeoutSeconds`, `appsecBodyReadTimeoutSeconds`, or `modsecBodyReadTimeoutSeconds`. The error SHALL name the key as configured and its replacement key, and say that the replacement takes a Go duration (for example `lapiHttpTimeoutSeconds: removed, use lapiHttpTimeout with a Go duration such as 2s`). Other leftover keys SHALL NOT fail validation.

#### Scenario: A removed key fails with its replacement
- **WHEN** the middleware config sets `appsecHttpTimeoutSeconds: 2`
- **THEN** `ValidateParams` returns an error that names `appsecHttpTimeoutSeconds` and `appsecHttpTimeout`
- **AND** Traefik does not serve the router that uses this middleware

#### Scenario: Key case does not matter
- **WHEN** the middleware config sets `LapiHttpTimeoutSeconds: 10`
- **THEN** `ValidateParams` returns an error that names `LapiHttpTimeoutSeconds` and `lapiHttpTimeout`

#### Scenario: Other unknown keys are ignored
- **WHEN** the middleware config sets a key that matches no field and is not a removed timeout key
- **THEN** `ValidateParams` returns no error for it
