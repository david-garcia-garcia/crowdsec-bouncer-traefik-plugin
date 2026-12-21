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

## Merge readiness
Ready for review. 0 items remain.

Priority: P2 — real operator harm (Range and header-scope decisions silently lost or downgraded) with limited blast radius, since it needs LAPI write access
Reviewed head: c742363b
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/256/checks |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-21-validate-ip-range-values pushed | `git` |
| OpenSpec | skip-invalid-ip-and-range-values | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/256 | pr-host |
| CI | build 158111a7 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/256/checks | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/256/checks |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_decisions_scopes](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-validate-ip-range-values/openspec/changes/archive/2026-12-21-skip-invalid-ip-and-range-values/proposal.md) — modified

Completed:
- [core_plugin_decisions_scopes](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-validate-ip-range-values/openspec/specs/core_plugin_decisions_scopes/spec.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-21-validate-ip-range-values on branch 2026-12-21-validate-ip-range-values targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/256; CI build 158111a7 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/256/checks.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Is a bare IP in Range scope still accepted? | additive asked — keeps existing behavior; requirement "Range values are validated with net.ParseCIDR" | assumed — yes: it is mapped to its host CIDR first, which then passes `net.ParseCIDR`; spec line on bare IP stays. | explore |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-validate-ip-range-values/devstate/staging/2026/12/2026-12-21-validate-ip-range-values/codereview_standards.md) — 0 total, 0 pending, 0 completed
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-validate-ip-range-values/devstate/staging/2026/12/2026-12-21-validate-ip-range-values/codereview_nitpicks.md) — 0 total, 0 pending, 0 completed
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-validate-ip-range-values/devstate/staging/2026/12/2026-12-21-validate-ip-range-values/codereview_spec.md) — 0 total, 0 pending, 0 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-validate-ip-range-values/devstate/staging/2026/12/2026-12-21-validate-ip-range-values/codereview_scope.md) — 1 total, 0 pending, 0 completed, 1 skipped
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-validate-ip-range-values/devstate/staging/2026/12/2026-12-21-validate-ip-range-values/codereview_security.md) — 0 total, 0 pending, 0 completed
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-validate-ip-range-values/devstate/staging/2026/12/2026-12-21-validate-ip-range-values/codereview_performance.md) — 0 total, 0 pending, 0 completed
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-validate-ip-range-values/devstate/staging/2026/12/2026-12-21-validate-ip-range-values/codereview_dead.md) — 0 total, 0 pending, 0 completed
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-21-validate-ip-range-values/devstate/staging/2026/12/2026-12-21-validate-ip-range-values/codereview_coverage.md) — 0 total, 0 pending, 0 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 2 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | c742363b25a1e759f051c7b37af9f77fe007851a | Card must match the branch you measured |

### Stored data model
- Redis decision store (and the in-process memory store): no key, field or format change. Ip-scoped values that are not an address (nor a /32 or /128) are no longer written as verbatim keys, and Range values that are not CIDRs are no longer written as `range-index` lines. Leftover verbatim keys expire with their TTL; leftover unparseable `range-index` lines never match and can still be dropped by an identical Range Deleted row. Rollback-compatible.
