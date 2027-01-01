## MODIFIED Requirements

### Requirement: Real stack covers LAPI and AppSec failure actions
The Pester suite SHALL include none-mode routes whose LAPI or AppSec host is unreachable, with `bouncerLapiFailureAction` / `bouncerAppsecFailureAction` set to `ban` and `passthrough`. Those routes SHALL set `lapiHttpTimeout` and `appsecHttpTimeout` to the harness HTTP timeout (`${HTTP_TIMEOUT_SECONDS}s`, 60 seconds in CI), or to `2s` on the unreachable-host routes. The suite MUST NOT set any `*HttpTimeoutSeconds` or `*BodyReadTimeoutSeconds` plugin key. The unreachable-LAPI routes SHALL set `lapiUnhealthyBackOffPeriodSecs: 0` and the unreachable-AppSec routes `appsecUnhealthyBackOffPeriodSecs: 0`, so every request exercises the failure action and none is a gate skip.

#### Scenario: Unreachable LAPI passthrough
- **WHEN** LAPI is unreachable and `bouncerLapiFailureAction` is `passthrough`
- **THEN** the request is allowed

#### Scenario: Unreachable LAPI ban
- **WHEN** LAPI is unreachable and `bouncerLapiFailureAction` is `ban`
- **THEN** the request is forbidden

#### Scenario: Unreachable AppSec passthrough
- **WHEN** AppSec is unreachable and `bouncerAppsecFailureAction` is `passthrough`
- **THEN** the request is allowed

#### Scenario: Unreachable AppSec ban
- **WHEN** AppSec is unreachable and `bouncerAppsecFailureAction` is `ban`
- **THEN** the request is forbidden

#### Scenario: Unreachable LAPI passthrough never backs off
- **WHEN** the readiness probe and the cases have sent more than 5 requests to the unreachable-LAPI passthrough route
- **THEN** every request is still allowed with no `ban:lapi-backoff`
