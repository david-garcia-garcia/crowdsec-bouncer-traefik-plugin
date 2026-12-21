# Storage

## Stored data model
- Redis decision store (and the in-process memory store): no key, field or format change. Ip-scoped values that are not an address (nor a /32 or /128) are no longer written as verbatim keys, and Range values that are not CIDRs are no longer written as `range-index` lines. Leftover verbatim keys expire with their TTL; leftover unparseable `range-index` lines never match and can still be dropped by an identical Range Deleted row. Rollback-compatible.
