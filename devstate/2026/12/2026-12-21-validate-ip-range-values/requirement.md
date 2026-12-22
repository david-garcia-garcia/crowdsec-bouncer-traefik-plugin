# Skip Ip-scoped decision values that are not IPs and Range values that are not CIDRs

## Upstream origin
- Upstream PR: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/454 (commit 78d9b2e2, "key the cache by the canonical IP and skip stream values that are not IPs")
- Cite it in the card. (In upstream the validation closed a Redis command injection through CR/LF with an inline-protocol client; the fork's simpleredis uses RESP arrays, so that part does not apply. Canonical client IP keys are already done and tested in the fork.)

## Facts (verified 2026-12-20)
`pkg/decisionstore/decision.go` `IPCacheKey` returns the raw trimmed text when an Ip-scoped value parses neither as an IP nor a CIDR (test pins "not-an-address"). In Redis the decision store keys share one prefix: Ip slots, header-scope slots (`<scope>:<value>`, e.g. `country:fr`) and the single Range blob key `range-index` (`pkg/decisionstore/redis.go:16`). A decision `Ip:range-index` would overwrite/delete the Range index; `Ip:country:fr` would collide with the Country slot. Requires the ability to create LAPI decisions (admin, machine/bouncer creds, CAPI/blocklist, a broken parser); never matches a real client.

## Owner decision (2026-12-20)
Validate at ingest, no Redis key-format change:
- An Ip-scoped decision whose value is not an IP (nor a /32 or /128 host CIDR) is skipped with a TRACE log (like unknown scopes).
- Range values are validated with `net.ParseCIDR` before entering the index.
Tests: `Ip:range-index` does not touch the range index (memory and real Redis, build tag `realredis`); `Ip:country:fr` does not overwrite the Country slot; an invalid Range is skipped; valid IP spellings unchanged.

## Current (code)
- Ip slot key: `pkg/decisionstore/decision.go` `IPCacheKey` collapses IP spellings and /32 or /128 host CIDRs to `net.IP.String()`; a wider CIDR or an unparseable value is returned trimmed, so it becomes a slot key verbatim.
- Single slot-key chokepoint: `pkg/decisionstore/decision.go` `slotKeys`, used by memory and Redis `PutMany`/`DeleteMany` (`pkg/decisionstore/memory.go`, `pkg/decisionstore/redis.go`).
- Redis key namespace: `pkg/decisionstore/redis.go` `RangeIndexKey = "range-index"` shares the slot prefix; header scopes key as `<scope>:<value>` (`HeaderScopeKey`, `pkg/decisionstore/decision.go`).
- Stream New (LAPI and CAPI/blocklist in alone mode, same function): `pkg/lapi/client_stream.go` `fetchAndApplyStreamDecisions` -> `pkg/lapi/client_decisions.go` `streamPutItem` (drops `SlotKey == ""` silently).
- Stream Deleted: `pkg/lapi/client_decisions.go` `streamDeleteItem` (no value check; the store skips an empty key).
- Live lookups: `pkg/lapi/client_live.go` / `pkg/lapi/client_decisions.go` `memoLive` -> `Store.Put`; Ip value is the parsed client address.
- Range: `pkg/lapi/client_stream.go` collects trimmed Range values; `pkg/decisionstore/range.go` `rangeIndexCIDR` maps a bare IP to a host CIDR and passes any other text through unvalidated into the index.
- Unknown-scope skip log: `pkg/lapi/client_decisions.go` `handleStreamCache:ignoredScope` (DEBUG).
- Pinned test: `pkg/decisionstore/zzz_ipcachekey_test.go` expects `not-an-address` and `10.0.0.0/8` to key verbatim.

## Out of scope
- Redis key-format change (separate namespaces for slots and the range index).
- The CR/LF Redis command injection from upstream: the fork's client sends RESP arrays.
- Canonical client IP keys (already in the fork).
- Collisions between two custom header scopes whose names or values contain `:`.
- Reporting skipped values anywhere other than a TRACE log (no metric, no WARN).

## Unknowns
- Whether an Ip-scoped wider CIDR (e.g. `10.0.0.0/8`) reaches the bouncer in practice; the owner rule skips it with the other non-IP values (explore confirms).
- Whether a bare IP in Range scope must stay accepted (today it becomes a host CIDR).

## Tensions
- Owner rule asks for TRACE; the unknown-scope skip it is compared to logs at DEBUG today.
- The ticket asks to update the test pinning `not-an-address`; the same table also pins `10.0.0.0/8` keyed verbatim, which the owner rule turns into a skip.
