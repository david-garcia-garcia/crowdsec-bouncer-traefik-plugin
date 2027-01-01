## ADDED Requirements

### Requirement: Connection limits are one positive number per leg
`CreateConfig` SHALL default `appsecMaxConnections`, `lapiMaxConnections`, and `modsecMaxConnections` to 128 and `rateLimitRedisMaxConnections` to 64. `ValidateParams` SHALL fail, with an error that starts with the Go field name, when `appsecMaxConnections` or `lapiMaxConnections` is below 1, and, on the middleware that owns the leg, when `modsecMaxConnections` or `rateLimitRedisMaxConnections` is below 1. There SHALL be no value for "no limit" and no separate setting for the connections kept idle.

#### Scenario: Zero connections fail startup
- **WHEN** `appsecMaxConnections` is 0
- **THEN** `ValidateParams` returns an error that starts with `AppsecMaxConnections`

#### Scenario: A subscriber's leftover is ignored
- **WHEN** `modsecEnabled` is false and `modsecMaxConnections` is 0
- **THEN** `ValidateParams` returns no error from that setting

## MODIFIED Requirements

### Requirement: Rate-limit settings are validated only on the owner
`rateLimitEnabled` SHALL default to false. Only a router with `rateLimitEnabled` true (the owner) SHALL have its `rateLimit*` settings validated, failing with an error that names the setting when a value is invalid; on any other router a leftover invalid bucket, duration, status, or password file SHALL NOT fail startup. `rateLimitFailureAction: captcha` SHALL pass whether or not the owner has a captcha instance name.

When `rateLimitEnabled` is true, `ValidateParams` SHALL fail, with an error that names the setting, when:

- `rateLimitStore` is not `redis` (default `redis`).
- `rateLimitRedisHost` is empty after trim (default `redis:6379`).
- `rateLimitRedisMaxConnections` is below 1 (default 64).
- `rateLimitRedisPasswordFile` is set and cannot be read (file-then-field lookup, as for `lapiRedisPasswordFile`). An empty password with no file SHALL pass.
- `rateLimitAlgorithm` is not `slidingWindow` or `tokenBucket` (default `slidingWindow`).
- `rateLimitSyncRate` is not a Go duration or is negative (default `200ms`; `0` is valid; validated under both algorithms, read only by `slidingWindow`).
- `rateLimitFailureAction` is not `passthrough`, `ban`, or `captcha` (default `passthrough`), with the same stems as `bouncerLapiFailureAction`.
- `rateLimitStatusCode` is below 100 or 600 and above (default 429).
- `rateLimitBuckets` is empty.
- a bucket row fails. Inner errors SHALL be index-prefixed `bucket %d: …` and wrapped `RateLimitBuckets: %w`. A row SHALL fail when: `name` is empty after trim, contains `:`, or repeats another row's name; a `method`, `path`, `host`, `headers`, or `cookies` pattern is not valid Go RE2, or `method` is `!!` or a bare `!`; `requests` is below 1; `window` is not a Go duration, is below 1s, or is not a whole number of seconds; `action` is set and is not `ratelimit`, `captcha`, or `log`; `algorithm` is set to any value (the error names `rateLimitAlgorithm`); `burst` is below 0, or is set while `rateLimitAlgorithm` is `slidingWindow` (the error names `rateLimitAlgorithm`); with `tokenBucket`, the full refill `burst` × `window` / `requests` (`burst` defaulting to `requests`) exceeds 8760h; a key part has an unknown `from`; `name` is missing on a `header`, `cookie`, or `query` part or set on any other part; `ipv4Prefix` is outside 1–32 or `ipv6Prefix` outside 1–128, or either is set on a part that is not `from: ip`; `pattern` is not valid Go RE2 or has no capture group.

A row with no predicate SHALL pass (it matches every request). `ValidateParams` SHALL compile and discard the bucket list; the owner's `New` SHALL compile it again into the rate-limit client. A `ValidateParams` failure SHALL cause `plugin.New` to return a nil handler and that error without opening any leg.

#### Scenario: Disabled leg ignores leftover invalid settings
- **WHEN** `rateLimitEnabled` is false
- **AND** `rateLimitBuckets` has a row with `window: 500ms` and `rateLimitRedisPasswordFile` points at a missing file
- **THEN** `ValidateParams` returns no error from those settings

#### Scenario: Enabled leg with no bucket fails
- **WHEN** `rateLimitEnabled` is true and `rateLimitBuckets` is empty
- **THEN** `ValidateParams` fails with an error that names `RateLimitBuckets`

#### Scenario: Fractional window fails
- **WHEN** a bucket has `window: 1500ms`
- **THEN** `ValidateParams` fails with an error that names `RateLimitBuckets` and `bucket 0`

#### Scenario: Catch-all bucket passes
- **WHEN** a bucket has `name`, `requests: 300`, `window: 1m`, a `key` of `from: ip`, and no predicate
- **THEN** `ValidateParams` returns no error from that bucket

#### Scenario: Pattern without a capture group fails
- **WHEN** a key part is `{from: path, pattern: "^/t/[^/]+/"}`
- **THEN** `ValidateParams` fails with an error that names `RateLimitBuckets`

#### Scenario: Captcha failure action on an owner without a captcha passes
- **WHEN** `rateLimitEnabled` is true, `rateLimitFailureAction` is `captcha`, and the owner has no captcha instance name
- **THEN** `ValidateParams` returns no error from that setting

#### Scenario: Captcha bucket on an owner without a captcha passes
- **WHEN** `rateLimitEnabled` is true, a bucket sets `action: captcha`, and the owner has no captcha instance name
- **THEN** `ValidateParams` returns no error from that bucket

#### Scenario: Bucket algorithm fails and names the limiter setting
- **WHEN** a bucket sets `algorithm: slidingWindow`
- **THEN** `ValidateParams` fails with an error that names `RateLimitBuckets`, `bucket 0`, and `rateLimitAlgorithm`

#### Scenario: Token bucket with burst passes
- **WHEN** `rateLimitAlgorithm` is `tokenBucket` and a bucket sets `burst: 20`
- **THEN** `ValidateParams` returns no error from that bucket

#### Scenario: Deny action fails
- **WHEN** a bucket sets `action: deny`
- **THEN** `ValidateParams` fails with an error that names `RateLimitBuckets` and `bucket 0`

#### Scenario: Missing password file fails when enabled
- **WHEN** `rateLimitEnabled` is true and `rateLimitRedisPasswordFile` points at a missing file
- **THEN** `ValidateParams` fails
- **AND** `New` returns a nil handler and that error
