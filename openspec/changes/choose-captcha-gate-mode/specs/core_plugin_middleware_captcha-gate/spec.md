# Spec Delta

## MODIFIED Requirements

### Requirement: Gate secret is dedicated and required when captcha is enabled
When `captchaEnabled` is true and `captchaGateMode` is `cookie`, the plugin SHALL require a non-empty gate HMAC secret from `CaptchaGateSecret` or `CaptchaGateSecretFile` (via existing variable resolution). The gate secret MUST NOT be derived from `CaptchaSecretKey` or the LAPI key. A subscriber leftover provider MUST NOT require a gate secret on that router. Mode `ip` MUST NOT require a gate secret.

#### Scenario: Enabled captcha without gate secret fails validation
- **WHEN** `captchaEnabled` is true and `captchaGateMode` is `cookie`
- **AND** gate secret resolves empty after file/env lookup
- **THEN** configuration validation rejects the middleware

#### Scenario: Subscriber leftover provider does not require gate secret
- **WHEN** `captchaEnabled` is false and leftover `captchaProvider` is set
- **AND** gate secret resolves empty
- **THEN** configuration validation does not fail from this rule

#### Scenario: Mode ip without gate secret
- **WHEN** `captchaEnabled` is true, `captchaGateMode` is `ip`, and gate secret resolves empty
- **THEN** configuration validation does not fail from this rule

### Requirement: Captcha grace does not use cache
The captcha package MUST NOT read or write the LAPI decision cache for grace. Leftover `{ip}_captcha` entries in cache MUST NOT cause `Check` to return true.

#### Scenario: Stale cache grace ignored
- **WHEN** cache contains `{remoteIP}_captcha` with legacy grace payload
- **AND** no valid gate cookie is present
- **THEN** `Check` returns false

## ADDED Requirements

### Requirement: Gate mode chooses the cookie or the client IP
`captchaGateMode` on the captcha owner SHALL choose how a solve is remembered, for every router that uses that captcha: `cookie` (default) or `ip`. In mode `ip` a solve MUST NOT set the gate cookie, and `Check` MUST NOT accept one. In mode `cookie` the plugin MUST NOT open the captcha Redis, and `captchaRedis*` settings MUST NOT change the captcha ownership key.

#### Scenario: Mode ip sets no cookie
- **WHEN** `captchaGateMode` is `ip` and the provider accepts an answer
- **THEN** the response is the solved 302 without a `crowdsec_captcha_gate` cookie

#### Scenario: Mode ip ignores a valid cookie
- **WHEN** `captchaGateMode` is `ip` and a request carries a cookie that mode `cookie` accepts, from an IP without a stored solve
- **THEN** `Check` returns false

#### Scenario: Leftover Redis settings in mode cookie
- **WHEN** `captchaGateMode` is `cookie` and `captchaRedisHost` changes
- **THEN** the captcha ownership key is the same and no Redis client is built

### Requirement: Mode ip stores the solve in Redis by client IP
In mode `ip`, a solve SHALL be stored in the Redis of `captchaRedisHost` under the captcha provider, a hash of the site key, and `req.IPAddrString()`, with the time of the solve as value and `captchaGracePeriodSeconds` as expiry. `Check` SHALL return true when that entry exists and its time is within the present grace period, on any replica or captcha instance with the same Redis, provider and site key.

#### Scenario: Same IP without a cookie
- **WHEN** an IP solved the captcha and sends a request without cookies within the grace period
- **THEN** `Check` returns true, also on another replica

#### Scenario: Another IP
- **WHEN** an IP that solved nothing sends a request
- **THEN** `Check` returns false

#### Scenario: Another widget on the same Redis
- **WHEN** an IP solved a captcha and asks for one with another site key
- **THEN** `Check` returns false

#### Scenario: Older than the grace period
- **WHEN** the stored time is older than `captchaGracePeriodSeconds`, or is not a time
- **THEN** `Check` returns false

### Requirement: A captcha Redis failure serves the captcha
In mode `ip`, a Redis command SHALL take at most 250 ms. When Redis gives no answer, `Check` SHALL return false and a right answer SHALL still get the solved 302. The failure SHALL log ERROR `crowdsec captcha redis unavailable`, at most once every 5 seconds. After 5 failures in a row Redis SHALL NOT be called for 10 seconds. A client that left MUST NOT count as a failure.

#### Scenario: Redis is down
- **WHEN** an IP solved the captcha and Redis then fails
- **THEN** `Check` returns false

#### Scenario: Repeated failures
- **WHEN** 5 commands in a row failed
- **THEN** the next `Check` returns false without calling Redis

### Requirement: The rate limit does not read the captcha Redis on every request
The rate-limit step SHALL decide whether to charge `captcha` buckets from the gate cookie alone. In mode `ip` it SHALL read the stored solve only when a `captcha` bucket is over its limit, and a stored solve lets the request continue.

#### Scenario: Under the limit
- **WHEN** `captchaGateMode` is `ip` and no bucket is over its limit
- **THEN** no command is sent to the captcha Redis

#### Scenario: Over the limit with a stored solve
- **WHEN** a `captcha` bucket is over its limit and the client IP has a stored solve
- **THEN** the request continues
