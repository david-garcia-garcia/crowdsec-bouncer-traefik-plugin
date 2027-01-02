## MODIFIED Requirements

### Requirement: A Redis failure applies the rate-limit failure action within a fixed time budget
The whole rate-limit step of one request SHALL run under a deadline of 250ms derived from the request context. Each Redis command SHALL use at most that remaining budget, including connection dial and retries. When the request context ends first, the step SHALL stop with that error.

In buffered mode (`rateLimitSyncRate` > 0) a Redis outage SHALL NOT be an error: `windowcounter` (utilities v1.0.9+) keeps counting on this replica, starting from zero for a key it has not read yet, answers with a nil error, skips Redis for one sync rate after a failure, and retries after that. Buckets SHALL then answer on this replica's local count, and `rateLimitFailureAction` SHALL NOT apply.

With `tokenBucket` there is no buffered mode: every take is one Redis round trip, so a Redis outage is an error as in exact mode.

When counting a hit returns an error (in exact mode or with `tokenBucket`: Redis unreachable or timeout; in every mode: the deadline) and the client has not canceled the request, the step SHALL stop evaluating buckets and SHALL apply the owner's `rateLimitFailureAction`, even when a `captcha` bucket was already over its limit in that walk:

- `passthrough` (default): the request continues to the AppSec step as if no bucket answered. The verdict header stays `a=pass` (`core_plugin_middleware_bouncer`). No drop is counted.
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

### Requirement: A Redis that keeps failing is skipped by the owner's backoff gate
In exact mode (`rateLimitSyncRate` `0`) and with `tokenBucket`, where a successful take proves that Redis answered, the owner's client SHALL hold one `pkg/admission` gate (key `ratelimit`) with cooldown `rateLimitUnhealthyBackOffPeriodSecs` (default `10`), shared by every subscriber of that client. Every take SHALL be admitted by the gate before it calls Redis and reported after it: success when the counter answered or Redis rejected the password (`simpleredis.ErrNoAuth`, a setting to fix, as AppSec reports a 401), failure on any other counter error. A take whose request context was canceled SHALL NOT be reported. The trip rule, the probe, and the fixed cooldown SHALL be the AppSec and ModSec gate's (`admission.TripFailures`, `admission.FailureRatio`).

While the gate backs off, a take SHALL NOT call Redis and SHALL return `ratelimit.ErrGateSkip`. The subscribing router SHALL then stop evaluating buckets and apply the owner's `rateLimitBackOffAction` instead of `rateLimitFailureAction`, with the same three answers and remediation headers `a=ban,r=ratelimit-backoff` / `a=captcha,r=ratelimit-backoff`, drop origin `plugin:ratelimit_failure`. `passthrough` (default) continues to the AppSec step with no drop and with verdict header `a=pass` (`core_plugin_middleware_bouncer`).

The gate SHALL log WARN `crowdsec ratelimit backoff started` (with `retryIn`) when it starts skipping and INFO `crowdsec ratelimit backoff ended` when a probe succeeds, once per transition and per client.

When the client is created with a gate, it SHALL log one WARN when `rateLimitBackOffAction` ranks below `rateLimitFailureAction` (passthrough < captcha < ban): `crowdsec bouncer backoff action laxer than failure action` with `failureAction`, `backOffAction`, `backOffPeriodSecs` and a hint naming `rateLimitBackOffAction` and `rateLimitUnhealthyBackOffPeriodSecs: 0`; and one WARN `crowdsec bouncer backoff action stricter than failure action` when it ranks above. Neither SHALL fail `New`, and a client without a gate SHALL log neither.

`rateLimitUnhealthyBackOffPeriodSecs` `0` SHALL build no gate. The buffered sliding window SHALL build no gate whatever the cooldown: it answers an outage from local counts and already skips Redis for one sync rate after a failure. The cooldown SHALL be part of the client's ownership key.

#### Scenario: A dead Redis in exact mode trips the gate and the backoff action answers
- **WHEN** `rateLimitSyncRate` is `0`, `rateLimitFailureAction` is `ban`, `rateLimitBackOffAction` is `passthrough`, `rateLimitUnhealthyBackOffPeriodSecs` is `10`, and Redis is unreachable
- **THEN** the first 5 requests are answered with `a=ban,r=ratelimit-failure`
- **AND** the next requests reach the backend without calling Redis, until the cooldown ends
- **AND** WARN `crowdsec ratelimit backoff started` is logged once and ERROR `crowdsec ratelimit redis unavailable` at most once per 5 seconds

#### Scenario: Backoff action ban answers a=ban,r=ratelimit-backoff
- **WHEN** the gate is backing off and `rateLimitBackOffAction` is `ban`
- **THEN** the response is the ban page with remediation header `a=ban,r=ratelimit-backoff` and drop origin `plugin:ratelimit_failure`

#### Scenario: A probe that succeeds ends the backoff
- **WHEN** the gate is backing off, the cooldown has elapsed, and Redis answers again
- **THEN** the next take calls Redis and INFO `crowdsec ratelimit backoff ended` is logged once

#### Scenario: A rejected password does not trip the gate
- **WHEN** `rateLimitSyncRate` is `0`, `rateLimitUnhealthyBackOffPeriodSecs` is `10`, and Redis rejects the password
- **THEN** every request gets `rateLimitFailureAction`, after more than 5 requests too
- **AND** WARN `crowdsec ratelimit backoff started` is not logged

#### Scenario: A laxer backoff action warns at load
- **WHEN** `rateLimitSyncRate` is `0`, `rateLimitUnhealthyBackOffPeriodSecs` is `10`, `rateLimitFailureAction` is `ban`, and `rateLimitBackOffAction` is `passthrough`
- **THEN** `New` returns a handler
- **AND** the client logs WARN `crowdsec bouncer backoff action laxer than failure action` once, when it is created

#### Scenario: Buffered mode and a zero cooldown build no gate
- **WHEN** `rateLimitSyncRate` is `200ms` with `slidingWindow`, or `rateLimitUnhealthyBackOffPeriodSecs` is `0`
- **THEN** the client has no gate and every take reaches the counter
