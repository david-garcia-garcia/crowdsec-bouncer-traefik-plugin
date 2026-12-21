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
