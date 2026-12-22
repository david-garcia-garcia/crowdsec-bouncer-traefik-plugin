# Spec Delta

## MODIFIED Requirements

### Requirement: The rate-limit client is opened on the owner with its policy
When `rateLimitEnabled` is true, `New` SHALL open one rate-limit client on the bind context it already uses for the other legs, before it returns the handler. That middleware is the owner. The client SHALL hold the Redis counter, the owner's compiled `rateLimitBuckets`, and the owner's `rateLimitFailureAction`, `rateLimitStatusCode`, `rateLimitResponseHeaders`, and `rateLimitQuotaHeaders` (the policy). It SHALL be held in the process reclaim table under an ownership key built from the owner's Traefik middleware name, `rateLimitRedisHost`, the resolved Redis password, `rateLimitRedisDatabase`, the parsed `rateLimitSyncRate`, `rateLimitAlgorithm`, the bucket rows, and the four policy settings. `rateLimitInstanceName` and `bouncerEnabled` MUST NOT be part of that key. A reload that keeps those values SHALL reuse the same client within the table grace. A change to any of them SHALL open a new client; it SHALL NOT reset the Redis counters, so a bucket keeps its count unless it is renamed.

The client SHALL be published under the owner's `rateLimitInstanceName` (`core_plugin_middleware_instance-slots`). Every router that subscribes to that name SHALL charge the owner's buckets and answer with the owner's policy. A router SHALL read its own `rateLimitBuckets`, `rateLimitFailureAction`, `rateLimitStatusCode`, `rateLimitResponseHeaders`, `rateLimitQuotaHeaders`, and `rateLimitRedis*` only when it has `rateLimitEnabled`; on any other router they SHALL be ignored.

When `rateLimitEnabled` is false, `New` SHALL NOT open a client, SHALL NOT dial Redis, and SHALL NOT read `rateLimitRedisPasswordFile`.

The Redis password SHALL be read with the file-then-field lookup (`rateLimitRedisPasswordFile`, then `rateLimitRedisPassword`). `rateLimitRedis*` settings SHALL NOT fall back to `lapiRedis*` settings.

When the client cannot be created (invalid Redis settings), `New` SHALL fail and release the holders it already opened. An unreachable Redis server at start SHALL NOT fail `New`; it is a request-time failure.

#### Scenario: Two subscribers share one client and one policy
- **WHEN** owner `rl-owner` publishes rate-limit instance `shared` with bucket `login` allowing 3 requests per minute and `rateLimitStatusCode` 503
- **AND** middlewares `app-a` and `app-b` set `bouncerEnabled` and `rateLimitInstanceName: shared` and no other `rateLimit*` setting
- **THEN** one rate-limit client is opened
- **AND** the fourth request of a client through `app-a` answers 503, and so does the fourth through `app-b`

#### Scenario: Two routers share one counter
- **WHEN** two Traefik routers use the same subscribing middleware
- **THEN** one rate-limit client is bound to both
- **AND** a hit on either router counts against the same bucket counter

#### Scenario: Disabled leg opens nothing
- **WHEN** `rateLimitEnabled` is false and `rateLimitRedisPasswordFile` points at a missing file
- **THEN** `New` succeeds
- **AND** no rate-limit client is opened

#### Scenario: Changed sync rate opens a new counter
- **WHEN** a reload changes the owner's `rateLimitSyncRate` from `200ms` to `0`
- **THEN** the new configuration uses a new client

#### Scenario: Changed algorithm opens a new client
- **WHEN** a reload changes the owner's `rateLimitAlgorithm` from `slidingWindow` to `tokenBucket`
- **THEN** the owner publishes a new client and its subscribers bind it

#### Scenario: Bucket edit opens a new client and keeps the count
- **WHEN** an owner reload changes bucket `login` from 3 to 5 requests per minute
- **AND** a client already sent 3 requests through a subscriber in the current window
- **THEN** the owner publishes a new client and its subscribers bind it
- **AND** that client's next 2 requests in the window reach the backend and the third is answered by `login`

#### Scenario: A subscriber's own rate-limit settings are ignored
- **WHEN** a subscriber with `rateLimitEnabled` false sets `rateLimitBuckets` and `rateLimitStatusCode: 418`
- **THEN** its requests are charged to the owner's buckets
- **AND** an over-limit request answers the owner's `rateLimitStatusCode`

#### Scenario: Unreachable Redis at start does not fail New
- **WHEN** `rateLimitEnabled` is true and nothing listens at `rateLimitRedisHost`
- **THEN** `New` returns a handler

#### Scenario: Quota headers follow the owner's setting
- **WHEN** the owner leaves `rateLimitQuotaHeaders` false and a subscriber without `rateLimitEnabled` sets it to true
- **THEN** responses through the subscriber carry no quota header
- **AND** when an owner reload sets it to true, the owner publishes a new client, the bucket counts are kept, and responses through the subscriber carry the headers
