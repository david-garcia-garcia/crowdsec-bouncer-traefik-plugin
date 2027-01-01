## MODIFIED Requirements

### Requirement: Solved challenge-marker POST does not reach origin
When captcha kind applies and `Check` is true, a POST that carries the challenge marker SHALL receive `302 Found` to the path and query of that request on the same origin. `Location` SHALL start with exactly one `/` and MUST NOT carry a scheme or a host, whatever form the request target had. The handler MUST NOT forward that POST to origin. The challenge marker is name `crowdsec_captcha_challenge` with value `v1`. Detection MUST NOT treat a provider response field as that marker. A GET that only carries the challenge marker or a provider field in the query is not a form POST. An ordinary POST that does not carry that marker SHALL still reach origin after `Check` is true, with its body unchanged, even when a provider response field is non-empty.

#### Scenario: Duplicate-tab form POST redirects
- **WHEN** captcha kind applies
- **AND** `Check` is true
- **AND** the request is POST
- **AND** challenge marker `crowdsec_captcha_challenge` equals `v1`
- **THEN** the response is `302 Found` to the same path and query
- **AND** origin MUST NOT receive the POST

#### Scenario: Ordinary POST after solve reaches origin
- **WHEN** captcha kind applies
- **AND** `Check` is true
- **AND** the request is POST
- **AND** challenge marker `crowdsec_captcha_challenge` is absent or not `v1`
- **THEN** the request is passed to origin (AppSec still runs when enabled)

#### Scenario: Application POST with a vendor token reaches origin
- **WHEN** captcha kind applies
- **AND** `Check` is true
- **AND** the request is POST
- **AND** a provider response field is non-empty
- **AND** challenge marker `crowdsec_captcha_challenge` is absent
- **THEN** the request is passed to origin with its body unchanged
- **AND** the response MUST NOT be `302 Found`

#### Scenario: Leftover form on a double-slash path stays on the same origin
- **WHEN** a solved-form POST is redirected
- **AND** the request target is `//evil.example/x?a=1`
- **THEN** `Location` is `/evil.example/x?a=1`
