# Requirement
IssueKey: 2026-12-21-trusted-ip-checker-once

Source: owner spec (`ticket/source.md`), copied in full below. Upstream origin: [maxlerebourg/crowdsec-bouncer-traefik-plugin#441](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/441) and issue [#440](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/440).

---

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

---

## Current (code)
- Plugin constructor: `plugin.go` `New` calls `configuration.ValidateParams(&config, log)`, then `bouncer.New(next, name, &config, subscriptions, log)`. One middleware instance per router per dynamic-config reload.
- First build: `pkg/configuration/configuration.go` `ValidateParams` -> `validateParamsIPs` -> `ip.NewChecker` for `BouncerForwardedHeadersTrustedIPs` and `BouncerClientTrustedIPs` (skipped when the list is empty); the built checker is discarded.
- Second build: `pkg/bouncer/bouncer.go` `New` (lines 70-71) calls `ip.NewChecker` for both lists again and ignores the error.
- Checker: `pkg/ip/checker.go` `NewChecker` inserts each entry into a vendored `iplookup.Helper` trie (`traefik-middleware-utilities/iplookup`).
- Error text: `pkg/ip/checker.go` wraps with `parsing CIDR trusted IPs %s: %w` and the vendored `iplookup` error already reads `iplookup: parse CIDR "X": ...`, so the entry appears twice. `validateParamsIPs` prefixes `<key> must be a list of IP/CIDR :`.
- Tests: `pkg/ip/zzz_checker_test.go` (invalid `/33` only checks that an error is returned); `bouncer.New` is called directly by many tests in `pkg/bouncer`, without `ValidateParams`.
- Specs: `openspec/specs/core_plugin_ip_radix-lookup/spec.md` (Invalid trusted CIDR fails construction); `openspec/specs/std_go_logger_debug-attrs/spec.md` (Bouncer initialized lists trusted IPs).
- yaegi trie cost: not found in this tree (measurements from the owner spec).

## Affected
- `plugin.go`, `pkg/configuration/configuration.go`, `pkg/bouncer/bouncer.go`, `pkg/ip/checker.go`
- Tests in `pkg/configuration`, `pkg/bouncer`, `pkg/ip` (and root if the plugin path is tested there)
- `knowledge/debt/` (two new notes)

## Out of scope (inferred, not taken)
- A cross-router checker cache keyed by list content (upstream #441); recorded as debt only.
- Any change to `traefik-middleware-utilities` (`iplookup` trie construction under yaegi); recorded as debt only.
- Other per-instance construction costs (action rules, templates).

## Unknowns
- Where the single build lives (ValidateParams keeps the checkers, or plugin.go builds once and passes them to `bouncer.New`) and how tests that call `bouncer.New` directly keep working.
- How to observe "built exactly once per instance" in a test without a production counter.

## Tensions
- Upstream #441 caches across routers; the owner decision takes only the per-instance double build. The fork's per-build cost under yaegi (~10.7x upstream) stays; debt notes carry it.
