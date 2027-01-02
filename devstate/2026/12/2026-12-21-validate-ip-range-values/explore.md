# Explore

## Concepts
- `pkg/decisionstore/decision.go` `IPCacheKey` / `slotKeys`: the one slot-key chokepoint. Memory and Redis `PutMany` / `DeleteMany` skip an empty key, so an empty key from `IPCacheKey` drops the value on every ingest path at once.
- `pkg/decisionstore/range.go` `rangeIndexCIDR`: the one Range-text chokepoint for `ApplyRangeIndex` upserts and removals (memory and Redis).
- `pkg/lapi/client_decisions.go` `streamPutItem` / `streamDeleteItem` and `pkg/lapi/client_stream.go` `fetchAndApplyStreamDecisions`: stream New and Deleted for LAPI and for CAPI/blocklist in alone mode (same function, other route). Owner of the TRACE skip log and of the new/deleted counts.
- `pkg/lapi/client_live.go` / `memoLive`: live/none writes; the Ip value is the already-parsed client address, header scopes go through `HeaderScopeKey`.

```
stream New/Deleted (LAPI, CAPI) --Ip/header--> streamPutItem / streamDeleteItem --> Store.PutMany/DeleteMany --> slotKeys --> IPCacheKey
                                --Range-----> rangeUpserts / rangeRemovals ---> Store.ApplyRangeBatch --> ApplyRangeIndex --> rangeIndexCIDR
live/none ---------------------------------> memoLive --> Store.Put --> slotKeys
```

- Call sites: `IPCacheKey` 1 (via `slotKeys`, 5 callers in memory.go/redis.go) + `SlotKey` 1 in `pkg/lapi`; `rangeIndexCIDR` 2 (ApplyRangeIndex). Roots searched: whole repo `*.go`.
- Reproduce (throwaway in-package probe, removed): Redis backend, Range `10.0.0.0/8` applied, then `Delete(Ip, "range-index")` -> `RangeIndex()` is empty (index wiped). Memory and Redis: `Put(Ip, "country:FR", captcha)` over a Country FR ban -> Country lookup returns captcha. `ApplyRangeIndex` with `bogus` -> blob `bogus=t`. Reproduced.
- Outside facts: in-tree only; upstream maxlerebourg/crowdsec-bouncer-traefik-plugin#454 cited from the ticket.

## Decisions
- `IPCacheKey` returns empty for a value that is neither an IP nor a /32 or /128 host CIDR; `slotKeys` then skips it for Put and Delete on both backends.
- Range upserts keep bare-IP-to-host-CIDR mapping, then are skipped unless `net.ParseCIDR` accepts the text; removals keep the raw-text match (design D2).
- `streamPutItem` and `streamDeleteItem` log `handleStreamCache:invalidValue` at TRACE (scope, value) when `SlotKey` is empty and do not count the item; the Range branches in `fetchAndApplyStreamDecisions` do the same for an invalid CIDR.
- Rejected: separate Redis namespaces for slots and the range index (owner chose ingest validation, no key-format change).
- Rejected: validating only in `pkg/lapi` (the store chokepoint also covers live Put and any future caller).
- Live contract: `openspec/specs/core_plugin_decisions_scopes/spec.md` (Ip canonical key says "parses as neither SHALL be keyed verbatim"; Range requirement; unparseable remove scenario) and `openspec/specs/core_plugin_lapi_stream-apply/spec.md`.

## Open questions
- Q: Is a bare IP in Range scope still accepted?
  Rank: additive asked — keeps existing behavior; requirement "Range values are validated with net.ParseCIDR"
  Decision: assumed — yes: it is mapped to its host CIDR first, which then passes `net.ParseCIDR`; spec line on bare IP stays.
  By: explore
- Q: Should an Ip-scoped wider CIDR (e.g. `10.0.0.0/8`), keyed verbatim today, be skipped too?
  Rank: bounded asked — changes `IPCacheKey` (1 call path, enumerated above); requirement Owner decision "not an IP (nor a /32 or /128 host CIDR) is skipped"
  Decision: resolved — conductor: skip it with the other non-IP values; a verbatim CIDR slot never matched a client lookup (lookup keys on the client address string). The pinned `10.0.0.0/8` row in `zzz_ipcachekey_test.go` expects an empty key.
  By: conductor
- Q: Should leftover invalid lines already in a shared `range-index` blob, or verbatim Ip slots already in Redis, be cleaned?
  Rank: additive incidental — would add a sweep nobody asked for; requirement Out of scope lists no key-format change
  Decision: resolved — conductor: no sweep; legacy slots expire with their TTL. Range removals keep today's raw-text match (only upserts are gated), so a leftover unparseable index line can still be dropped by its own Deleted row; it never matches a client (membership rebuild uses `ParseCIDR`).
  By: conductor
- Q: TRACE or DEBUG for the skip log (unknown scopes log at DEBUG)?
  Rank: additive asked — new log line; requirement Owner decision "skipped with a TRACE log"
  Decision: resolved — TRACE, per owner decision; the unknown-scope DEBUG line is not changed.
  By: explore
- Q: Who owns the canonical Ip key?
  Rank: additive asked — reuses an existing owner; requirement Facts name `IPCacheKey`
  Decision: resolved — `pkg/decisionstore.IPCacheKey` stays the single owner; the request path keeps `clientRequest.remoteIP`; no second helper.
  By: explore
- Q: Should the TRACE `handleStreamCache:invalidValue` line also fire for a header-scope stream value that has no slot key (for example an empty value)?
  Rank: additive incidental — same skip path as Ip (`storableValue` asks `SlotKey` for both); requirement names Ip and Range only
  Decision: resolved — conductor: keep it; a header-scope row with no slot key was already skipped, and the TRACE line makes that skip visible like the Ip one.
  By: conductor
