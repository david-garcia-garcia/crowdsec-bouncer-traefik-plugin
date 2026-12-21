## ADDED Requirements

### Requirement: Request-header settings stay outside the AppSec namespace on a router with AppSec
When `bouncerEnabled` is true and either `appsecEnabled` is true or `appsecInstanceName` is set, `ValidateParams` SHALL fail when `bouncerTraceHeadersCustomName`, `bouncerForwardedHeadersCustomName`, a `bouncerDecisionScopeHeaders` header, or a `bouncerActionRules` `headers` key starts with `X-Crowdsec-Appsec-`, compared case-insensitively. The error SHALL name that setting. `plugin.New` SHALL then return a nil handler and that error before opening any leg. Otherwise those names SHALL pass.

#### Scenario: Trace header in the namespace fails on an AppSec router
- **WHEN** `bouncerEnabled` and `appsecEnabled` are true and `bouncerTraceHeadersCustomName` is `X-Crowdsec-Appsec-Request-Id`
- **THEN** `ValidateParams` returns an error that names `BouncerTraceHeadersCustomName`
- **AND** `New` returns a nil handler and that error

#### Scenario: Casing does not hide the namespace
- **WHEN** `bouncerEnabled` is true, `appsecInstanceName` is set, and `bouncerTraceHeadersCustomName` is `x-crowdsec-appsec-request-id`
- **THEN** `ValidateParams` returns an error that names `BouncerTraceHeadersCustomName`

#### Scenario: Other header settings in the namespace fail
- **WHEN** `bouncerEnabled` and `appsecEnabled` are true
- **AND** `bouncerForwardedHeadersCustomName` is `X-Crowdsec-Appsec-Ip`, or a `bouncerDecisionScopeHeaders` header is `X-Crowdsec-Appsec-Country`, or a `bouncerActionRules` row has a `headers` key `X-Crowdsec-Appsec-Foo`
- **THEN** `ValidateParams` returns an error that names `BouncerForwardedHeadersCustomName`, `BouncerDecisionScopeHeaders`, or `BouncerActionRules` respectively

#### Scenario: Router without AppSec accepts the name
- **WHEN** `appsecEnabled` is false, `appsecInstanceName` is empty, and `bouncerTraceHeadersCustomName` is `X-Crowdsec-Appsec-Request-Id`
- **THEN** `ValidateParams` returns no error from that setting

#### Scenario: A name outside the namespace passes
- **WHEN** `bouncerEnabled` and `appsecEnabled` are true and `bouncerTraceHeadersCustomName` is `X-Request-Id`
- **THEN** `ValidateParams` returns no error from that setting
