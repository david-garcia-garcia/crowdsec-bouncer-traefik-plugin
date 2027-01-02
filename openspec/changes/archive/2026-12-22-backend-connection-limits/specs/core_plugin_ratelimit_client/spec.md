## ADDED Requirements

### Requirement: Rate-limit Redis connections are capped and all kept
The rate-limit Redis client SHALL open at most `rateLimitRedisMaxConnections` connections at once and keep every one of them for the next command. The value SHALL be on the ownership key, so an edit opens a new client.

#### Scenario: The setting sizes the pool
- **WHEN** the owner sets `rateLimitRedisMaxConnections` to 3
- **THEN** the Redis client has a pool size of 3 and keeps 3 idle connections
- **AND** the ownership key differs from the one of another value
