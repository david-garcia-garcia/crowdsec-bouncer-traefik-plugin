## MODIFIED Requirements

### Requirement: Live GET outcomes are recorded by health
After an admitted live GET the outcome SHALL be recorded on the gate. A failure SHALL be a transport error or timeout, a missing transport, any 5xx (502, 503, and 504 included), 429, or a response-body read error. A success SHALL be any 2xx (with or without a decision, and including a JSON or duration parse error) and any 4xx other than 429. A 401 or 403 SHALL still use `bouncerLapiFailureAction`. Stream, alone, CAPI login, and the alone token renewal MUST NOT record on any gate.

#### Scenario: 401 does not trip the gate
- **WHEN** LAPI answers 401 on every live GET
- **THEN** the gate never trips
- **AND** every lookup still uses `bouncerLapiFailureAction`

#### Scenario: 503 spends the budget
- **WHEN** LAPI answers 503 on 5 live GETs in a row
- **THEN** the gate trips

#### Scenario: 429 spends the budget
- **WHEN** LAPI answers 429 on 5 live GETs in a row
- **THEN** the gate trips

#### Scenario: Parse error is a success for the gate
- **WHEN** LAPI answers 200 with a body that is not valid decision JSON
- **THEN** the gate records a success
- **AND** the lookup still uses `bouncerLapiFailureAction`

#### Scenario: Timeout spends the budget
- **WHEN** a live GET times out after `lapiHttpTimeout`
- **THEN** the gate records a failure
