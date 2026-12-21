## Context

See proposal.md - Why. Every Ip and header-scope write and delete, on memory and Redis, goes through `slotKeys` -> `IPCacheKey`, and both backends skip an empty key. Every Range upsert and removal goes through `ApplyRangeIndex` -> `rangeIndexCIDR`.

## Goals / Non-Goals

**Goals:** close the `Ip:range-index` and `Ip:<scope>:<value>` collisions and keep non-CIDR text out of `range-index`, at the store chokepoints so live memo and future callers are covered too.

**Non-Goals:** a Redis key-format change; sweeping leftover verbatim slots or unparseable index lines already stored; a metric or WARN for skipped values.

## Decisions

- D1 `IPCacheKey` returns `""` when the trimmed value is neither `net.ParseIP` nor a `net.ParseCIDR` host prefix (`ones == bits`). Alternative rejected: a separate validator in `pkg/lapi` only, which would leave `Store.Put` callers open.
- D2 Range: a new `rangeUpsertCIDR` (host mapping from `rangeIndexCIDR`, then `net.ParseCIDR`) gates the upsert loop of `ApplyRangeIndex`; removals keep `rangeIndexCIDR`, so an unparseable removal still drops only an identical raw line (the "Identical unparseable text still matches" contract stays). Alternative rejected: gate removals too, which would leave pre-existing junk lines with no way out.
- D3 `pkg/lapi`: `streamPutItem` and `streamDeleteItem` log `handleStreamCache:invalidValue` at TRACE with `scope` and `value` when `decisionstore.SlotKey` is empty and return false (not counted). The Range New branch (`addRangeUpsert`, called from `fetchAndApplyStreamDecisions`) does the same with a new exported `decisionstore.RangeUpsertCIDR` check. TRACE per the owner decision.

## Risks / Trade-offs

- [A legacy verbatim Ip slot in Redis can no longer be deleted by its Deleted row] -> it never matched a client lookup and expires with its TTL.
- [Logging the raw value at TRACE] -> slog quotes the value; TRACE is off by default.
