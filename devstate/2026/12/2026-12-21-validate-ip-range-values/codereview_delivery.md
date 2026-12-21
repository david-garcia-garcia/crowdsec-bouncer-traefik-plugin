# Delivery

## Motivation
The decision store keeps every Ip slot, every header-scope slot (`<scope>:<value>`, for example `country:FR`) and the single Range blob `range-index` under one Redis key prefix. An Ip-scoped decision value that parsed neither as an address nor as a CIDR was keyed verbatim, and an Ip-scoped wider CIDR such as `10.0.0.0/8` was too.

So a decision `Ip:range-index` overwrote the shared Range index on New and deleted it on Deleted: every Range ban stopped matching on every instance that hydrates from that blob, until the next full stream startup rewrote it. A decision `Ip:country:FR` overwrote the Country `FR` slot (a ban could become a captcha, or be deleted). A Range value that was not a CIDR entered `range-index` as a dead line. Creating such a decision needs LAPI write access (admin, machine or bouncer credentials, a CAPI or blocklist entry, or a broken parser), and such a value never matches a real client, so the cost was silent loss of other decisions rather than a direct bypass.

Upstream origin: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/454 (commit `78d9b2e2`, "key the cache by the canonical IP and skip stream values that are not IPs"). This fork differs: upstream also closed a CR/LF Redis command injection through its inline-protocol client, which does not apply to the fork's RESP-array client; canonical client IP keys were already in the fork. Here the change closes the key collisions with the range index and the header-scope slots.

Priority: P2 — real operator harm (Range and header-scope decisions silently lost or downgraded) with limited blast radius, since it needs LAPI write access

## Implementation
Validation sits on the two store chokepoints, so every ingest path (stream New and Deleted for LAPI, CAPI and blocklists in alone mode, and the live/none memo) is covered without a Redis key-format change. `IPCacheKey` now returns an empty key for anything that is not an address or a /32 or /128 host CIDR, and both backends already skip an empty key on Put and Delete. Range upserts go through a new `RangeUpsertCIDR` (bare IP mapped to its host CIDR, then `net.ParseCIDR`); removals keep the raw-text match so a leftover unparseable line can still be dropped. In `pkg/lapi`, stream New and Deleted rows that are skipped this way log `handleStreamCache:invalidValue` at TRACE with scope and value and are not counted as applied. Tests cover `Ip:range-index` and `Ip:country:FR` on memory, an in-process RESP server and a real Redis (`realredis`), an invalid Range upsert, and the stream counts and TRACE records.

## What this changes
**Operators.** None.
**Admin users.** None.
**Developers.** `decisionstore.IPCacheKey` returns an empty key for an Ip value that is not an address (it used to return the text), and `decisionstore.RangeUpsertCIDR` is new.
**End users.** None.
