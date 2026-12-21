# Explore

## Concepts
- `plugin.go` `New`: one call per router per dynamic-config reload. Runs `configuration.ValidateParams(&config, log)`, then `bouncer.New(next, name, &config, subscriptions, log)`.
- `pkg/configuration/configuration.go` `ValidateParams` -> `validateParamsIPs`: builds an `ip.Checker` for each non-empty trusted list (forwarded-headers hops, trusted clients) and discards it. Error: `<Key> must be a list of IP/CIDR :<err>`.
- `pkg/bouncer/bouncer.go` `New` (lines 70-71): builds both checkers again, error ignored, and stores them in `trustedHops` / `trustedClients` (`ip.PoolStrategy`).
- `pkg/ip/checker.go` `NewChecker`: inserts every entry into a vendored `iplookup.Helper` trie. Its wrap `parsing CIDR trusted IPs %s: %w` names the entry, and the vendored error `iplookup: parse CIDR %q: ...` names it again.

```
plugin.New ──ValidateParams──> ip.NewChecker x2 (discarded)
           └─bouncer.New─────> ip.NewChecker x2 (kept)
```

- Call sites (roots searched: whole repo, `vendor/` excluded): `ValidateParams` has 1 production caller (`plugin.go`) and 48 test calls in `pkg/configuration`; `bouncer.New` has 1 production caller (`plugin.go`), 17 test calls in `pkg/bouncer` and 1 in `pkg/bouncer/zzz_yaegi_leg_binding_test.go`. `ip.NewChecker` outside tests: only the two sites above.
- Reproduce: not reproduced at runtime; read in code (two builds per list per instance on the plugin path). Costs are the owner spec's measurements (`requirement.md` Facts).
- Outside facts: in-tree only (vendored `traefik-middleware-utilities` v1.0.12 `iplookup/helper.go`; `AddCIDR` wraps `net.ParseCIDR` errors with the CIDR text). Upstream #441 (cross-router cache) from the owner spec.

## Decisions
- Build once: `ValidateParams` returns the checkers it built, as `configuration.TrustedIPCheckers{ForwardedHeaders, Client *ip.Checker}`, built by one exported `configuration.NewTrustedIPCheckers(config, log)`. `plugin.go` passes them to `bouncer.New`, which takes a `TrustedIPCheckers` argument and no longer calls `ip.NewChecker`.
- An empty list builds an empty checker in `NewTrustedIPCheckers` (today `bouncer.New` builds one too), so `bouncer.New` never receives nil for a configured instance.
- Error text: `NewChecker` stops repeating the entry (the `iplookup` error already names it); the key prefix reads `<Key> must be a list of IP/CIDR: <err>`.
- Tests: `pkg/configuration` counts builds through a package-level builder (`newChecker = ip.NewChecker`) swapped in the test: one build per list per `ValidateParams`, and the returned checkers are the built ones. `pkg/bouncer`: `New` stores the given checker pointers. `pkg/configuration` / `pkg/ip`: an invalid entry is named exactly once.
- Debt notes: `knowledge/debt/2026-12-21-iplookup-trie-build-under-yaegi.md`, `knowledge/debt/2026-12-21-cross-router-trusted-ip-checker-cache.md`, with the owner spec's measurements.
- Rejected: keeping the checkers in unexported `Config` fields (hidden state on Traefik's decoded struct; yaegi exposes struct fields to Traefik's decoder through reflection).
- Rejected: validating entries with `net.ParseCIDR` and building only in `bouncer.New` (copies the `iplookup` acceptance rule; mirrors library internals).
- Rejected: a cross-router cache keyed by list content (upstream #441); out of scope by owner decision, recorded as debt.
- Live contract: `openspec/specs/core_plugin_ip_radix-lookup` (Invalid trusted CIDR fails construction). Propose decides whether "built once per instance" and "entry named once" become scenarios there.

## Open questions
- Q: How does a test observe that each list is built exactly once per instance without a production counter?
  Rank: additive incidental — adds an unexported package-level builder variable in `pkg/configuration`; no criterion names the seam (criterion 3 names only the outcome)
  Decision: assumed — `var newChecker = ip.NewChecker` in `pkg/configuration`; the test swaps it for a counting wrapper. `bouncer.New` reuse is proven by pointer identity. Root `plugin.go` wiring is covered by the compiler (the only path to a checker is the `ValidateParams` return) and by the mutation check. The conductor accepted this seam at devdocsimpact.
  By: explore
- Q: Who owns the trusted-hop and trusted-client pools (trust-hop identity)?
  Rank: additive asked — no new identity source; Owner decision line 1 "build each configured trusted list once per instance and reuse it in bouncer.New"
  Decision: resolved — `pkg/ip.Checker` built from `BouncerForwardedHeadersTrustedIPs` / `BouncerClientTrustedIPs` stays the owner; `GetRemoteIP` keeps consuming it. This change only moves where it is built.
  By: explore
- Q: Change the `ValidateParams` and `bouncer.New` signatures?
  Rank: bounded asked — 1 production caller each plus 48 / 18 test calls enumerated above, all migrated here; Owner decision line 1 "ValidateParams returns/keeps the checkers, or plugin.go builds once and passes them"
  Decision: resolved — yes, `ValidateParams` returns `(TrustedIPCheckers, error)` and `bouncer.New` takes `TrustedIPCheckers`; every caller migrates in this change.
  By: explore
- Q: Which text names a bad trusted entry once, given that both the `iplookup` wrap and the `net.ParseError` it wraps name it?
  Rank: additive asked — changes only the wrap inside `ip.NewChecker`; Owner decision line 2 "Fix the cosmetic error message that repeats the invalid entry"
  Decision: resolved — `NewChecker` keeps only the wrapped `*net.ParseError` (`parsing CIDR trusted IPs: invalid CIDR address: <entry>`), falling back to the whole error when there is none; the key prefix reads `<Key> must be a list of IP/CIDR: `. The double naming inside `iplookup` is noted in the yaegi debt note; the library is not changed.
  By: implement
- Q: Where is the double-named CIDR inside the vendored `iplookup` error fixed?
  Rank: additive asked — no plugin code change; library follow-up only
  Decision: resolved — in `traefik-middleware-utilities`, when the yaegi trie debt item (`knowledge/debt/2026-12-21-iplookup-trie-build-under-yaegi.md`) is taken; the plugin then drops the `NewChecker` workaround. Recorded in that debt note.
  By: conductor
