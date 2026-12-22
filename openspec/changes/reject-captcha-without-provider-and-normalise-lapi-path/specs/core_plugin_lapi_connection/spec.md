## ADDED Requirements

### Requirement: The lapiPath trailing slash is optional
In `live`, `none`, and `stream`, `lapi.Prepare` SHALL append `/` to a `LapiPath` that does not end with one, so an empty path becomes `/`. The decisions, stream, and usage-metrics URLs, `SessionHex`, and the ownership key SHALL all read that value; no URL builder or identity marshaler normalises the path again. In `alone`, `lapi.Prepare` SHALL set the path to `/` whatever `lapiPath` says.

#### Scenario: Both spellings call the same URLs
- **WHEN** `lapiPath` is `/lapi` or `/lapi/`
- **THEN** the plugin requests `/lapi/v1/decisions`, `/lapi/v1/decisions/stream`, and `/lapi/v1/usage-metrics`

#### Scenario: Empty path is the root
- **WHEN** `lapiPath` is empty
- **THEN** the plugin requests `/v1/decisions`, `/v1/decisions/stream`, and `/v1/usage-metrics`

#### Scenario: Both spellings share the identity
- **WHEN** two configs for the same middleware name differ only in `lapiPath` `/lapi` versus `/lapi/`
- **THEN** their `SessionHex` values are equal
- **AND** their ownership keys are equal
