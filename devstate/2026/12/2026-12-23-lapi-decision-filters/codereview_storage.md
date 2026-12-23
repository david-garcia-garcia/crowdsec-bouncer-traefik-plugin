# Storage

## Stored data model
- Redis decision cache (`lapiRedisEnabled`): no field added, modified or removed. The key prefix (`SessionHex`) of a connection with decision filters includes those filters, so it starts its own set of keys. Without filters the prefix is the same. No migration is needed.
