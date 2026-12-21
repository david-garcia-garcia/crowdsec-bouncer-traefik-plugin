## Motivation
Traefik builds one instance of this middleware per router, and rebuilds all of them on every dynamic-config reload. Each instance turns its two trusted-IP lists (`bouncerForwardedHeadersTrustedIps`, `bouncerClientTrustedIps`) into lookup tries. It did that twice: `ValidateParams` built each list to check it and threw the result away, then `bouncer.New` built the same list again to use it.

Under yaegi, which is how Traefik runs the plugin, one build of a 955-entry list takes 16.8 ms on the measuring machine (0.23 ms compiled). With 1,400 routers sharing one such list, a reload spent about 47 s building trusted lists, against about 4.4 s for upstream on the same machine. Upstream issue https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/440 reports the same shape in production: 20-70 s to apply a config with about 2,000 routers, and 6.31 s of reload CPU on a laptop with upstream v1.8.2.

A bad entry was also named twice in the startup error: `parsing CIDR trusted IPs X: iplookup: parse CIDR "X": invalid CIDR address: X`.

Upstream fixed the reload cost in https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/441 by caching built checkers across routers, keyed by list content and capped at 16 lists. This change does less: it only removes the double build inside each instance, which halves the cost. The cross-router cache and the higher per-build cost of the `iplookup` trie under yaegi (about 10.7x upstream's slice) are recorded as debt.

Priority: P2 — operators with many routers and long trusted lists wait tens of seconds for each config reload; limited to that setup.

## Implementation
`configuration.ValidateParams` now returns the pools it builds, as `TrustedIPCheckers` (forwarded-header hops and trusted clients), each built once by `configuration.NewTrustedIPCheckers`. `plugin.go` keeps them and passes them to `bouncer.New`, which takes them as an argument, stores them and no longer calls `ip.NewChecker`. An empty list gives an empty pool, as before. The validation order and the other checks are unchanged.

`ip.NewChecker` now keeps only the `*net.ParseError` that the `iplookup` error wraps, so the error reads `BouncerClientTrustedIPs must be a list of IP/CIDR: parsing CIDR trusted IPs: invalid CIDR address: 192.168.1.0/33`, with the key and the entry each named once. `traefik-middleware-utilities` is not changed. Not breaking: no setting, default or accepted value changes.

Proof: a `pkg/configuration` test counts builds through the package's builder variable and asserts one build per list per `ValidateParams`, and that the returned checkers are the ones built; a `pkg/bouncer` test asserts `New` stores the given checkers; `pkg/configuration` and `pkg/ip` tests assert a bad entry is named once. Mutations (a second build, a rebuilt checker in `New`, the old error wrap, empty checkers passed from `plugin.go`) each fail a test. The root package also passes under yaegi.

## What this changes
**Operators.** Config reloads spend half as long building trusted-IP lists, and a bad trusted entry is named once in the startup error.
**Admin users.** None.
**Developers.** `configuration.ValidateParams` returns `(TrustedIPCheckers, error)`, and `bouncer.New` takes those `TrustedIPCheckers` after the config and builds no trusted-IP pool of its own.
**End users.** None.

## Merge readiness
Ready for review. 1 items remain.

Priority: P2 — operators with many routers and long trusted lists wait tens of seconds for each config reload; limited to that setup.
Reviewed head: c6558657
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/254/checks |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-21-trusted-ip-checker-once pushed | `git` |
| OpenSpec | build-trusted-ip-checkers-once | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/254 | pr-host |
| CI | build dc3e4461 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/254/checks | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/254/checks |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_ip_radix-lookup](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-trusted-ip-checker-once/openspec/changes/archive/2026-12-21-build-trusted-ip-checkers-once/proposal.md) — modified

Completed:
- [core_plugin_ip_radix-lookup](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-trusted-ip-checker-once/openspec/specs/core_plugin_ip_radix-lookup/spec.md) — modified


## Deviations from the ask
None.

## Follow-up issues
- [ ] [Speed up iplookup trie construction under yaegi](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-trusted-ip-checker-once/knowledge/debt/2026-12-21-iplookup-trie-build-under-yaegi.md) — building the `iplookup` trie under yaegi is about 10.7x upstream's slice; the fix belongs in `traefik-middleware-utilities`, which this ticket does not change.


## How this fits together
Ticket 2026-12-21-trusted-ip-checker-once on branch 2026-12-21-trusted-ip-checker-once targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/254; CI build dc3e4461 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/254/checks.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| How does a test observe that each list is built exactly once per instance without a production counter? | additive incidental — adds an unexported package-level builder variable in `pkg/configuration`; no criterion names the seam (criterion 3 names only the outcome) | assumed — `var newChecker = ip.NewChecker` in `pkg/configuration`; the test swaps it for a counting wrapper. `bouncer.New` reuse is proven by pointer identity. Root `plugin.go` wiring is covered by the compiler (the only path to a checker is the `ValidateParams` return) and by the mutation check. The conductor accepted this seam at devdocsimpact. | explore |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-trusted-ip-checker-once/devstate/staging/2026/12/2026-12-21-trusted-ip-checker-once/codereview_standards.md) — 2 total, 0 pending, 1 completed, 1 skipped
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-trusted-ip-checker-once/devstate/staging/2026/12/2026-12-21-trusted-ip-checker-once/codereview_nitpicks.md) — 1 total, 0 pending, 0 completed, 1 skipped
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-trusted-ip-checker-once/devstate/staging/2026/12/2026-12-21-trusted-ip-checker-once/codereview_spec.md) — 0 total, 0 pending, 0 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-trusted-ip-checker-once/devstate/staging/2026/12/2026-12-21-trusted-ip-checker-once/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-trusted-ip-checker-once/devstate/staging/2026/12/2026-12-21-trusted-ip-checker-once/codereview_security.md) — 0 total, 0 pending, 0 completed
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-trusted-ip-checker-once/devstate/staging/2026/12/2026-12-21-trusted-ip-checker-once/codereview_performance.md) — 0 total, 0 pending, 0 completed
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-trusted-ip-checker-once/devstate/staging/2026/12/2026-12-21-trusted-ip-checker-once/codereview_dead.md) — 0 total, 0 pending, 0 completed
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-trusted-ip-checker-once/devstate/staging/2026/12/2026-12-21-trusted-ip-checker-once/codereview_coverage.md) — 1 total, 0 pending, 0 completed, 1 skipped


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 2 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | c65586573c28045cbc349e00122c7300d9fcde40 | Card must match the branch you measured |

### Stored data model
None.
