# Spec Delta

## MODIFIED Requirements

### Requirement: A LAPI backoff answer is labelled as backoff
A LAPI backoff `ban` or `captcha` SHALL set the remediation header reason `lapi-backoff` (`a=ban,r=lapi-backoff`, `a=captcha,r=lapi-backoff`) and SHALL count the drop under usage-metrics origin `plugin:lapi_failure`. A `ban` SHALL use RemediationReason `LAPI`. A backoff `passthrough` SHALL record no drop and, while `bouncerRemediationHeadersLegStates` is off, SHALL set no remediation header (`core_plugin_middleware_bouncer`).

#### Scenario: Backoff ban header and origin
- **WHEN** `bouncerRemediationHeadersCustomName` is set and the LAPI gate skip answers `ban`
- **THEN** the header value is `a=ban,r=lapi-backoff`
- **AND** the dropped request counts under origin `plugin:lapi_failure`

#### Scenario: Real failure keeps its own reason
- **WHEN** the LAPI gate admits the GET and LAPI times out with `bouncerLapiFailureAction` `ban`
- **THEN** the header value is `a=ban,r=lapi-failure`
