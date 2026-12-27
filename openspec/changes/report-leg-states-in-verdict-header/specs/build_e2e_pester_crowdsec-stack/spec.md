# Spec Delta

## ADDED Requirements

### Requirement: Real stack covers the leg states in the verdict header
`waf_backoff.Tests.ps1` SHALL cover `bouncerRemediationHeadersLegStates` on one route of `dynamic/waf-backoff.yml` that uses the four legs on its own connections: LAPI on `crowdsec`, the rate limit on `dragonfly`, AppSec through `appsec-flaky`, and ModSec through `waf-flaky`. Every failure and backoff action of the two WAF legs SHALL be the default `passthrough`, with a 10 s cooldown. The routes that leave the setting off SHALL keep their assertions unchanged.

#### Scenario: Healthy request
- **WHEN** a clean request hits the route with every container up
- **THEN** the origin answers with header `a=pass,lapi=ok,ratelimit=ok,appsec=ok,modsec=ok`
- **AND** Traefik's JSON access log carries that value for the request

#### Scenario: AppSec outage
- **WHEN** `appsec-flaky-test` is stopped
- **THEN** a clean request reaches the origin with `a=pass,lapi=ok,ratelimit=ok,appsec=failure,modsec=ok`
- **AND** a CRS payload is blocked with `a=ban,r=modsec,lapi=ok,ratelimit=ok,appsec=failure,modsec=blocked`
- **AND** once the gate has tripped, a clean request reaches the origin with `a=pass,lapi=ok,ratelimit=ok,appsec=backoff,modsec=ok`

#### Scenario: ModSec outage
- **WHEN** `waf-flaky-test` is stopped
- **THEN** a clean request reaches the origin with `a=pass,lapi=ok,ratelimit=ok,appsec=ok,modsec=failure`
- **AND** once the gate has tripped, a clean request reaches the origin with `a=pass,lapi=ok,ratelimit=ok,appsec=ok,modsec=backoff`
