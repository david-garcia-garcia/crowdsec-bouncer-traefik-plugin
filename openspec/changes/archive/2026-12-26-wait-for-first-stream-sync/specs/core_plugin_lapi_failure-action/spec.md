## ADDED Requirements

### Requirement: The end of the startup wait marks the stream unhealthy
When the time of `lapiStreamStartupWaitSeconds` runs out before a stream poll succeeded, the stream SHALL be unhealthy, whatever number of polls failed, so `bouncerLapiFailureAction` applies to a client without a known decision. With `lapiUpdateMaxFailure: -1` it SHALL stay healthy. The next successful poll SHALL restore healthy. A poll that succeeds as the time runs out MUST leave the stream healthy. The Client SHALL log one WARN line `crowdsec stream startup wait timed out`.

#### Scenario: The first poll hangs past the limit
- **WHEN** `lapiStreamStartupWaitSeconds` is `1`, `lapiUpdateMaxFailure` is `0`, and the first stream GET is still unanswered after 1 second
- **THEN** the stream is unhealthy
- **AND** it is healthy again once a poll succeeds

#### Scenario: Unhealthy is turned off
- **WHEN** the same happens with `lapiUpdateMaxFailure` `-1`
- **THEN** the stream stays healthy
