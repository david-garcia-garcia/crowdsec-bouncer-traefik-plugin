# Devdocs impact
change: skip-invalid-ip-and-range-values

## Units
- Ip cache key — pattern — `pkg/decisionstore/decision.go` `IPCacheKey`
- Range index upsert validation — subsystem — `pkg/decisionstore/range.go` `RangeUpsertCIDR` / `ApplyRangeIndex`
- DecisionStore Redis logical keys — subsystem — `pkg/decisionstore` Put/Delete on one key prefix
- Stream apply skip of invalid values — subsystem — `pkg/lapi/client_decisions.go` `storableValue`, `pkg/lapi/client_stream.go` `addRangeUpsert`

## Findings
- [x] stale-usage  Ip cache key — `core_plugin_decisionscope` Language term and How-to said a non-IP value is keyed verbatim; now empty key, skipped on Put and Delete, wider CIDR included
- [x] stale-usage  Range index upsert validation — `core_plugin_decisionscope` Gotchas did not say upserts are ParseCIDR-gated while removals keep the raw-text match
- [x] stale-usage  DecisionStore Redis logical keys — `core_plugin_decisionstore` How-to and Gotchas did not say the Ip key is canonical-only, so a text value cannot land on a header-scope slot or `range-index`
- [x] stale-usage  Stream apply skip of invalid values — `core_plugin_lapi_stream-apply` How-to had no `handleStreamCache:invalidValue` TRACE skip and no count rule for it

README and `docs/` carry no text on Ip value keying or Range value validation; no change there. `openspec/specs` is folded by archive.
