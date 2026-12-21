## MODIFIED Requirements

### Requirement: Non-positive body limit is the default cap
An `appsecBodyLimit` of `0` or less SHALL be treated as 10485760 bytes, the same value as the omitted default, both for the copy cap and for the AppSec reclaim identity. `Query` SHALL always cap the copied client body at that effective limit and MUST NOT copy an unbounded body. A body longer than the limit SHALL still be forwarded to origin whole, with only its first bytes inspected, also when origin starts its response while it still reads the request body (full duplex, `core_plugin_wafhop_shared-request`).

#### Scenario: Zero limit caps at 10 MiB
- **WHEN** `appsecBodyLimit` is `0` and a POST body is longer than 10485760 bytes
- **THEN** AppSec receives the first 10485760 bytes as POST
- **AND** origin can still read the original body in full

#### Scenario: Negative limit is capped
- **WHEN** `appsecBodyLimit` is `-1`
- **THEN** the effective limit is 10485760

#### Scenario: Zero and omitted share one Client
- **WHEN** two Opens for the same middleware name and knobs differ only in `appsecBodyLimit` `0` versus omitted
- **THEN** the ownership keys are equal
