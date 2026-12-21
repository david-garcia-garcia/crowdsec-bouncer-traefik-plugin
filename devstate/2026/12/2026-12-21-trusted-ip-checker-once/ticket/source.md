# Build each trusted-IP checker once per middleware instance (not twice)

## Upstream origin
- Upstream PR: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/441 (commit 0ef9358b, "build each trusted IP list once instead of once per router")
- Upstream issue: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/440
- The delivery card MUST cite both.

## Facts (measured 2026-12-20)
- Traefik builds one middleware instance per router on every dynamic-config reload. Per instance the fork builds each trusted list twice: `ValidateParams` -> `validateParamsIPs` -> `ip.NewChecker` (`pkg/configuration/configuration.go`), then `bouncer.New` builds both checkers again (`pkg/bouncer/bouncer.go:69-70`). `plugin.go` calls ValidateParams then bouncer.New.
- One `ip.NewChecker` with 955 entries (900 IPv4 /24 + 55 IPv6 /48), same machine: compiled Go fork 0.23 ms vs upstream v1.8.2 0.28 ms; under yaegi (devel) fork 16.8 ms vs upstream 1.57 ms (~10.7x; cost of building the `iplookup` trie under yaegi). Issue scenario (1,400 routers, one list built twice per router): upstream ~4.4 s on this machine vs fork ~47 s. Issue #440 reported 6.31 s reload CPU on an Apple M laptop (Traefik 3.8.0, upstream v1.8.2, 955 CIDRs, 1,400 routers) and 20-70 s config apply in production (~2,000 routers).

## Owner decision (2026-12-20)
1. ONLY remove the double construction: build each configured trusted list once per instance and reuse it in `bouncer.New` (e.g. ValidateParams returns/keeps the checkers, or plugin.go builds once and passes them). Halves reload cost. No cross-router cache in this ticket.
2. Fix the cosmetic error message that repeats the invalid entry (`parsing CIDR trusted IPs X: iplookup: parse CIDR "X": ...`).
3. Test: each list is built exactly once per instance (and validation errors still name the entry once).
4. Record two technical-debt notes under `knowledge/debt/` (one file each, repo conventions):
   a. Optimize `iplookup` trie construction under yaegi in `traefik-middleware-utilities` (~10.7x slower than upstream's slice; affects other iplookup users such as LAPI ranges). Include the measurements above.
   b. Cross-router checker cache keyed by list content (as upstream #441: comma-joined key, capped at 16 lists), with the measurements above.
