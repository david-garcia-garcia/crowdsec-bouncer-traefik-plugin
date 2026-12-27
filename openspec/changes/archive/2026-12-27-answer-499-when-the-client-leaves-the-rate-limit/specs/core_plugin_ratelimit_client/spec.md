## MODIFIED Requirements

### Requirement: A Redis failure applies the rate-limit failure action within a fixed time budget
The whole rate-limit step of one request SHALL run under a deadline of 250ms derived from the request context. Each Redis command SHALL use at most that remaining budget, including connection dial and retries. When the request context ends first, the step SHALL stop with that error.

In buffered mode (`rateLimitSyncRate` > 0) a Redis outage SHALL NOT be an error: `windowcounter` (utilities v1.0.9+) keeps counting on this replica, starting from zero for a key it has not read yet, answers with a nil error, skips Redis for one sync rate after a failure, and retries after that. Buckets SHALL then answer on this replica's local count, and `rateLimitFailureAction` SHALL NOT apply.

With `tokenBucket` there is no buffered mode: every take is one Redis round trip, so a Redis outage is an error as in exact mode.

When counting a hit returns an error (in exact mode or with `tokenBucket`: Redis unreachable or timeout; in every mode: the deadline) and the client has not canceled the request, the step SHALL stop evaluating buckets and SHALL apply the owner's `rateLimitFailureAction`, even when a `captcha` bucket was already over its limit in that walk:

- `passthrough` (default): the request continues to the AppSec step as if no bucket answered. No remediation header. No drop is counted.
- `ban`: the ban page with `bouncerRemediationStatusCode`, remediation header `a=ban,r=ratelimit-failure`, drop origin `plugin:ratelimit_failure`.
- `captcha`: the subscribing router's captcha gate, remediation header `a=captcha,r=ratelimit-failure`, drop origin `plugin:ratelimit_failure`. A valid gate cookie lets the request continue. A request matched by a `bypassCaptcha` action rule continues. A router without a usable captcha client serves a ban (`a=ban,r=captcha-downgrade`) and logs it as `core_plugin_ratelimit_buckets` "Rate-limit captcha downgrades log on transitions" says, never WARN `crowdsec bouncer captcha unsubscribed`.

When the counter returns an error together with a local verdict, the failure action SHALL decide and the local verdict SHALL be ignored.

Each failing request SHALL log at DEBUG with the client address and the error. The plugin MUST NOT log a WARN or ERROR per failing request: a counter error SHALL log ERROR `crowdsec ratelimit redis unavailable` with the owner's `traefikName` and `instanceName`, `host` and `error` through the 5-second debounce ModSec uses for `crowdsec modsec sidecar unavailable`. An error caused by the request context being canceled SHALL NOT log it. With the buffered sliding window, a take that returns no error while the limiter reports a Redis outage (`windowcounter.Limiter.Outage`) SHALL log the same ERROR through the same debounce, with `since` (the limiter's first failure of that outage) and a `detail` saying the limit holds per replica. The library's own per-dial and per-command lines SHALL stay at DEBUG.

#### Scenario: Unreachable Redis with passthrough lets the request through
- **WHEN** `rateLimitSyncRate` is `0`, `rateLimitFailureAction` is `passthrough`, and Redis is unreachable
- **THEN** the request reaches the backend
- **AND** the request spends no more than the 250ms budget in the rate-limit step

#### Scenario: Unreachable Redis with ban answers the ban page
- **WHEN** `rateLimitSyncRate` is `0`, `rateLimitFailureAction` is `ban`, and Redis is unreachable
- **AND** `bouncerRemediationHeadersCustomName` is `X-Remediation`
- **THEN** the response status is `bouncerRemediationStatusCode`
- **AND** `X-Remediation` is `a=ban,r=ratelimit-failure`

#### Scenario: Unreachable Redis with a token bucket applies the failure action
- **WHEN** `rateLimitAlgorithm` is `tokenBucket`, `rateLimitSyncRate` is `200ms`, `rateLimitFailureAction` is `ban`, and Redis is unreachable
- **THEN** the response is the ban page with remediation header `a=ban,r=ratelimit-failure`

#### Scenario: Unreachable Redis in buffered mode keeps the local limit
- **WHEN** `rateLimitSyncRate` is `200ms`, `rateLimitFailureAction` is `ban`, Redis is unreachable, and a `ratelimit` bucket allows 1 request per minute
- **THEN** the first request from a client reaches the backend
- **AND** the second is answered with `rateLimitStatusCode` and remediation header `a=ban,r=ratelimit,b=<bucket>`, not `a=ban,r=ratelimit-failure`

#### Scenario: Unreachable Redis in buffered mode logs the outage
- **WHEN** `rateLimitSyncRate` is above `0` with `slidingWindow`, Redis is unreachable, and requests are counted
- **THEN** each take returns no error and builds no gate
- **AND** ERROR `crowdsec ratelimit redis unavailable` is logged at most once per 5 seconds, with the owner's `traefikName`, `instanceName`, `host`, `error`, and `since`

#### Scenario: Failure-action captcha honours bypassCaptcha
- **WHEN** `rateLimitSyncRate` is `0`, `rateLimitFailureAction` is `captcha`, and Redis is unreachable
- **AND** a `bypassCaptcha` action rule matches the request
- **THEN** the request continues to the AppSec step

#### Scenario: Failure-action captcha on a router without a captcha does not warn per request
- **WHEN** the owner's `rateLimitFailureAction` is `captcha`, Redis is unreachable in exact mode, and the subscribing router has no captcha instance name
- **AND** two requests reach the rate-limit step
- **THEN** both are answered with `a=ban,r=captcha-downgrade`
- **AND** WARN `crowdsec bouncer captcha unsubscribed` is not logged

#### Scenario: Slow Redis does not hold the request past the budget
- **WHEN** Redis accepts the connection but does not answer
- **THEN** the rate-limit step returns within the 250ms budget
- **AND** in exact mode it applies `rateLimitFailureAction`

## ADDED Requirements

### Requirement: A client that leaves is not a rate-limit failure
When counting a hit returns an error or a gate skip and the client has canceled the request, the bouncer SHALL answer HTTP 499 `Client Closed Request` with remediation header `a=error,r=client-disconnected`, as it does for the WAF legs. It SHALL NOT apply `rateLimitFailureAction` or `rateLimitBackOffAction`, SHALL NOT count a drop, SHALL NOT call the next step, and SHALL log at TRACE only. The 250ms step deadline is not the client leaving and SHALL keep applying the failure action.

#### Scenario: Client leaves while Redis has not answered
- **WHEN** `rateLimitFailureAction` is `ban` and the client cancels before the counter answers
- **THEN** the response is HTTP 499 with `a=error,r=client-disconnected`, not a ban
- **AND** no drop is counted under `plugin:ratelimit_failure`
- **AND** the backend is not called

#### Scenario: Client leaves with passthrough
- **WHEN** `rateLimitFailureAction` is `passthrough` and the client cancels before the counter answers
- **THEN** the response is HTTP 499 and the backend is not called
