# Speed up iplookup trie construction under yaegi

IssueKey: 2026-12-21-trusted-ip-checker-once
Size: large
Action: note

## Why this follow-up
Every trusted-IP pool is an `iplookup.Helper` trie from `traefik-middleware-utilities`. Building it is cheap compiled and costly under yaegi, which is how Traefik runs the plugin. Measured 2026-12-20 on one machine, one `ip.NewChecker` with 955 entries (900 IPv4 /24 + 55 IPv6 /48):

| Build | This plugin (iplookup trie) | Upstream v1.8.2 (slice) |
| --- | --- | --- |
| Compiled Go | 0.23 ms | 0.28 ms |
| yaegi (devel) | 16.8 ms | 1.57 ms |

Under yaegi the trie build is about 10.7x upstream's. In the scenario of upstream issue https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/440 (1,400 routers, one list), a reload built each list twice per router before this ticket: about 47 s on the measuring machine against about 4.4 s for upstream. Building once per instance halves the plugin figure; the per-build gap stays. Other `iplookup` users pay the same cost (LAPI stream/alone Range membership).

## Why it was not taken
The owner limited this ticket to removing the double build per instance, with no change to `traefik-middleware-utilities`. The fix belongs in that library (cheaper node allocation, or a bulk build that sorts and inserts once), followed by a tag and a vendor bump here.

## Risks
Reloads with many routers and long trusted lists stay slow under yaegi (issue #440 reports 20-70 s config apply with about 2,000 routers in production). A library change touches every `iplookup` caller, so it needs its own benchmarks under yaegi.

## Context
`pkg/ip/checker.go` (`NewChecker`), `vendor/github.com/david-garcia-garcia/traefik-middleware-utilities/iplookup/` (`AddCIDR`, radix insert). The library's `AddCIDR` error also names the CIDR twice (quoted, then inside the wrapped `net.ParseError`); the plugin works around it in `NewChecker`. Fix that message in `traefik-middleware-utilities` when this item is taken, then drop the workaround.
