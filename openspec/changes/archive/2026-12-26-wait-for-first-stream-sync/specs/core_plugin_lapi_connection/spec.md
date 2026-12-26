## ADDED Requirements

### Requirement: The constructor can wait for the first stream sync
In `stream` and `alone`, when `lapiStreamStartupWaitSeconds` is greater than `0` and the DecisionStore holds no finished sync, `lapi.Open` SHALL return only after the first of: a stream poll that succeeded, that many seconds since the Client was created, or `Close` of the Client. The deadline SHALL belong to the Client: every `Open` that gets the same Client waits for what is left of it, not for a new one. The wait MUST NOT run inside the reclaim create or wake hook. `lapiStreamStartupWaitSeconds` SHALL default to `0`, which does not wait, and MUST NOT be on the ownership key. In `live` and `none` it SHALL have no effect. While the wait is open, the poll after a failed one SHALL start 1 second later (or one interval, if shorter); afterwards the normal retry delay applies. In `alone` with a wait, `New` MUST NOT log in to CAPI itself: the first poll logs in, inside the limit.

A wait that is not shorter than `reclaimGraceSeconds` SHALL log one WARN line when it opens, because on a reload the connections of the previous configuration close after that grace.

#### Scenario: LAPI answers after a few failures
- **WHEN** `lapiStreamStartupWaitSeconds` is `30` and LAPI rejects the first two stream GETs
- **THEN** `Open` returns after the third one succeeded
- **AND** the stream is healthy and its decisions are applied

#### Scenario: LAPI never answers
- **WHEN** `lapiStreamStartupWaitSeconds` is `1` and LAPI does not answer the stream GET
- **THEN** `Open` returns a Client and no error after about 1 second

#### Scenario: Several routers share one limit
- **WHEN** two constructors open the same Client while LAPI is down
- **THEN** both return at the same deadline
- **AND** a constructor that opens it after the deadline does not wait

#### Scenario: The store already holds a sync
- **WHEN** a new Client opens over a DecisionStore whose stream already synced
- **THEN** `Open` does not wait

#### Scenario: The wait is as long as the reclaim grace
- **WHEN** `lapiStreamStartupWaitSeconds` and `reclaimGraceSeconds` are both `30`
- **THEN** one WARN line says the wait is not shorter than the grace

#### Scenario: Default does not wait
- **WHEN** `lapiStreamStartupWaitSeconds` is not set and LAPI does not answer
- **THEN** `Open` returns without waiting for the poll
