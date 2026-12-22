## ADDED Requirements

### Requirement: LAPI connections are capped and all kept
The one LAPI `http.Transport` SHALL set `MaxConnsPerHost`, `MaxIdleConns`, and `MaxIdleConnsPerHost` to `lapiMaxConnections`, so at most that many connections are open at once, for request-path and background calls together, and every one of them is kept for the next call. A call that finds all of them busy SHALL wait for one within its own timeout.

#### Scenario: Bursts over the cap reuse the same connections
- **WHEN** `lapiMaxConnections` is 4 and three bursts of 32 concurrent live lookups run one after another
- **THEN** every lookup is answered
- **AND** LAPI sees at most 4 connections opened

#### Scenario: Connections change Opens a new Client and keeps the store
- **WHEN** two configs for the same middleware name differ only on `lapiMaxConnections`
- **THEN** the LAPI ownership keys differ
- **AND** `SessionHex` is equal
