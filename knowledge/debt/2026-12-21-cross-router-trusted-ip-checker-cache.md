# Share trusted-IP checkers across routers with the same list

IssueKey: 2026-12-21-trusted-ip-checker-once
Size: medium
Action: note

## Why this follow-up
Traefik builds one middleware instance per router on every dynamic-config reload, and each instance builds its own trusted-IP pools, even when every router lists the same CIDRs. Upstream https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/441 (commit 0ef9358b, for issue https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/440) caches the built checker by list content: the key is the comma-joined list, and the cache holds at most 16 lists.

Measured 2026-12-20 on one machine: one 955-entry build is 16.8 ms under yaegi. With 1,400 routers sharing one list, building once per instance still costs about 23 s per reload (about 47 s before this ticket); a content-keyed cache builds it once per process. Issue #440 reports 6.31 s reload CPU on an Apple M laptop with upstream v1.8.2 before #441 (Traefik 3.8.0, 955 CIDRs, 1,400 routers).

## Why it was not taken
The owner limited this ticket to building each list once per instance. A shared cache is process-global state that outlives the routers a reload replaces, so it needs its own design: key normalization (order, whitespace), eviction beyond 16 lists, and safe access from concurrent constructors.

## Risks
Reload time stays linear in the number of routers. A cache keyed only by raw text misses lists that differ in order or spacing, and an unbounded cache grows with every distinct list.

## Context
`pkg/configuration/configuration.go` (`NewTrustedIPCheckers`), `plugin.go` (`New`), `pkg/ip/checker.go`. Checkers are read-only after construction, so sharing one between routers is safe for `ContainsIP`.
