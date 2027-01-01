## Purpose

After a captcha provider confirms a solve, the middleware SHALL remember grace where `captchaGateMode` says: in a signed browser cookie, scoped per browser and without any store, or by client IP in a Redis of its own. It never uses the LAPI decision cache.

## Requirements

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

### Requirement: Bind-IP mode is configurable
The plugin SHALL expose `captchaGateBindIP` as a boolean defaulting to true. When true, the gate cookie payload SHALL include the client IP string chosen by `GetRemoteIP` and validation SHALL require an exact string match to the request's `remoteIP`. When false, validation SHALL ignore IP in the payload and only verify HMAC and expiry.

#### Scenario: Bind-IP rejects IP mismatch
- **WHEN** `captchaGateBindIP` is true
- **AND** the gate cookie payload IP differs from the request `remoteIP`
- **THEN** `Check` returns false

### Requirement: Successful solve sets signed gate cookie then redirects
When `captchaGateMode` is `cookie`, on successful provider verify the captcha handler SHALL set cookie `crowdsec_captcha_gate` with HttpOnly, Path=/, SameSite=Lax, MaxAge equal to captcha grace seconds, no Domain attribute, and Secure when the inbound-request scheme is `https`. The handler MUST NOT read `X-Forwarded-Proto` or `Request.TLS` to set Secure. The cookie value SHALL be `v1.<unix_issued>.<0|1>.<ip>.` plus base64url HMAC-SHA256 of the prefix (bind flag 1 with bound IP string, 0 with empty ip in cookie-only mode). Expiry SHALL be `issued + CaptchaGracePeriodSeconds` with up to 30 seconds clock skew on the low side. HMAC comparison SHALL use constant-time equality.

#### Scenario: Valid cookie passes Check within grace
- **WHEN** the browser presents a gate cookie whose HMAC and expiry are valid
- **AND** bind-IP mode matches the request IP when enabled
- **THEN** `Check` returns true

#### Scenario: Missing or tampered cookie fails Check
- **WHEN** `captchaGateMode` is `cookie` and the gate cookie is absent, malformed, expired, or HMAC-invalid
- **THEN** `Check` returns false

#### Scenario: Scheme https sets Secure
- **WHEN** `captchaGateMode` is `cookie` and provider verify succeeds
- **AND** the inbound-request scheme is `https`
- **THEN** the set `crowdsec_captcha_gate` cookie has Secure

#### Scenario: Scheme http omits Secure
- **WHEN** `captchaGateMode` is `cookie` and provider verify succeeds
- **AND** the inbound-request scheme is `http`
- **THEN** the set `crowdsec_captcha_gate` cookie does not have Secure

### Requirement: Captcha grace does not use cache
The captcha package MUST NOT read or write the LAPI decision cache for grace. Leftover `{ip}_captcha` entries in cache MUST NOT cause `Check` to return true.

#### Scenario: Stale cache grace ignored
- **WHEN** cache contains `{remoteIP}_captcha` with legacy grace payload
- **AND** the client has no valid gate cookie in mode `cookie`, or no stored solve in mode `ip`
- **THEN** `Check` returns false

### Requirement: Gate mode chooses the cookie or the client IP
`captchaGateMode` on the captcha owner SHALL choose how a solve is remembered, for every router that uses that captcha: `cookie` (default) or `ip`. In mode `ip` a solve MUST NOT set the gate cookie, and `Check` MUST NOT accept one. In mode `cookie` the plugin MUST NOT open the captcha Redis, and `captchaRedis*` settings MUST NOT change the captcha ownership key; in mode `ip` the cookie settings MUST NOT.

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

### Requirement: A captcha Redis outage applies the owner's action
In mode `ip`, a Redis command SHALL take at most 250 ms. When Redis gives no answer, `Check` SHALL report the owner's `captchaRedisFailureAction`; while the backoff gate skips Redis, `captchaRedisBackOffAction`. Both SHALL be `captcha` (default, also when empty), `passthrough`, or `ban`. `captcha` SHALL serve the challenge. `passthrough` SHALL let the request continue, except a challenge-form POST, which the captcha answers. `ban` SHALL write the ban page with header `a=ban,r=captcha-failure`, or `a=ban,r=captcha-backoff` for a skip, under the origin of the check that asked for the captcha. A right answer whose solve cannot be stored SHALL still get the solved 302.

After 5 failures in a row Redis SHALL NOT be called for `captchaRedisUnhealthyBackOffPeriodSecs` (default 10; 0 turns the gate off). A client that left MUST NOT count as a failure and gets no action. A wait for a free connection or a rejected password gets the failure action and MUST NOT trip the gate. The failure SHALL log ERROR `crowdsec captcha redis unavailable`, at most once every 5 seconds, without the Redis password. With the gate on, two actions that differ SHALL log one WARN at Open.

#### Scenario: Default action
- **WHEN** an IP solved the captcha and Redis then fails
- **THEN** a request that is due a captcha gets the challenge

#### Scenario: Passthrough
- **WHEN** both actions are `passthrough`, Redis fails, and a request without the challenge form is due a captcha
- **THEN** the request continues

#### Scenario: Ban
- **WHEN** both actions are `ban`, Redis fails, and a request is due a captcha
- **THEN** the response is a ban with `a=ban,r=captcha-failure`, and `a=ban,r=captcha-backoff` once the gate skips Redis

#### Scenario: Repeated failures
- **WHEN** 5 commands in a row failed
- **THEN** the next `Check` reports the backoff action without calling Redis

#### Scenario: Busy connections
- **WHEN** more than 5 commands in a row found no free connection
- **THEN** the next `Check` still calls Redis

### Requirement: The rate limit does not read the captcha Redis on every request
The rate-limit step SHALL decide whether to charge `captcha` buckets from the gate cookie alone. In mode `ip` it SHALL read the stored solve only when it is about to answer with the captcha: a `captcha` bucket is over its limit, a client posts the challenge form, or the failure or backoff action is `captcha`. A stored solve lets a request over a `captcha` bucket continue.

#### Scenario: Under the limit
- **WHEN** `captchaGateMode` is `ip`, no bucket is over its limit, the counter answers, and the request is not a challenge-form POST
- **THEN** no command is sent to the captcha Redis

#### Scenario: Over the limit with a stored solve
- **WHEN** a `captcha` bucket is over its limit and the client IP has a stored solve
- **THEN** the request continues
