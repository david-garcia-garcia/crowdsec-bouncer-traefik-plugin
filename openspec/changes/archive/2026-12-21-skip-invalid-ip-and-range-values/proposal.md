## Why

In Redis the decision store keeps Ip slots, header-scope slots (`<scope>:<value>`) and the single Range blob `range-index` under one key prefix, and an Ip-scoped value that is not an address is keyed verbatim. A decision `Ip:range-index` therefore overwrites or deletes the shared Range index, and `Ip:country:FR` overwrites the Country slot; a Range value that is not a CIDR enters the index as a dead line. Upstream origin: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/454 (commit `78d9b2e2`, "key the cache by the canonical IP and skip stream values that are not IPs"). Canonical client IP keys are already in this fork, and the CR/LF Redis injection upstream closed does not apply to the fork's RESP-array client; this change closes the key collisions.

## What Changes

- An Ip-scoped decision value that is neither an IP address nor a `/32` or `/128` host CIDR is not stored and does not delete anything, on every ingest path (stream New and Deleted for LAPI and for CAPI/blocklist in alone mode, live/none memo). Stream ingest logs the skip at TRACE and does not count it as applied.
- A Range upsert whose value does not parse as a CIDR (after a bare IP is mapped to its host CIDR) is not written to `range-index`; stream ingest logs it at TRACE and does not count it. A Range removal keeps today's raw-text match, so a leftover unparseable line can still be dropped by its own Deleted row.
- Valid IP spellings keep their canonical key. No Redis key-format change. Not breaking: a skipped value never matched a client lookup.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_decisions_scopes`: MODIFIED "Ip decisions key on the canonical address" (a value that parses as neither is skipped, not keyed verbatim) and "Range decisions match by CIDR containment" (an upsert that is not a CIDR is skipped).

## Impact

- `pkg/decisionstore/decision.go` (`IPCacheKey`), `pkg/decisionstore/range.go` (Range upsert gate).
- `pkg/lapi/client_decisions.go` (`streamPutItem`, `streamDeleteItem`), `pkg/lapi/client_stream.go` (Range New branch): TRACE skip and counts.
- Tests in `pkg/decisionstore` (memory, in-process RESP, `realredis`) and `pkg/lapi`.
