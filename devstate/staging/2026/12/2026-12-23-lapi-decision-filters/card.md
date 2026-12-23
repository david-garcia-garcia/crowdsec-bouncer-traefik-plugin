## Motivation
CrowdSec LAPI can narrow the decisions it returns by origin and by scenario, on both the stream and the live endpoint. The plugin sends none of those parameters, so each connection receives every decision LAPI holds.

Take an installation where a firewall bouncer already drops the community blocklist (`CAPI`). The Traefik middleware still downloads, stores and enforces those same decisions, and nothing in its settings can leave them out. `bouncerOriginBasedDecisionRemap` only softens a decision by origin on one router, after the download. No setting selects by scenario, so "only HTTP scenarios here" cannot be expressed at all.

Left alone, such installations keep a duplicate copy of large lists in memory or Redis, and block at the proxy what the operator wanted handled elsewhere.

There is also a gap in how the stream request is built: `lapiStreamScopes` values are joined into the query without encoding, so a value with `&` or `#` changes the request.

Upstream context: [maxlerebourg/crowdsec-bouncer-traefik-plugin#473](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/473) (open) replaces [maxlerebourg/crowdsec-bouncer-traefik-plugin#430](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/430) (closed unmerged), for the feature request [maxlerebourg/crowdsec-bouncer-traefik-plugin#312](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/312). This is a separate implementation for this repository.

Priority: P2 — operators download and enforce decisions they want left out, with only a per-router remap by origin as a workaround

## Implementation
One normalizer turns the three lists into canonical words: split on commas, trimmed, blanks dropped, known origins in CrowdSec's own spelling, scenario words in lowercase, then de-duplicated and sorted. Startup validation, the connection key, the decision store identity and the request all read that result, so two different filters never share stored decisions. Without filters, the requests and both keys stay the same.

The query is encoded once, when the connection opens, and appended to the stream request, the live IP query and the live header-scope query. The `lapiStreamScopes` words go through the same encoder.

`alone` reads CAPI, not LAPI, so it ignores the filters: they are not sent, they are not in either key, and one warning says so when the connection opens. In the other modes an origin CrowdSec does not ship is kept and logged once. `lists:<name>` in `lapiOrigins` stops the middleware that connects at startup.

One limit comes from LAPI and is documented: in `stream`, LAPI picks the longest decision per scope, value and type before it filters, so a longer decision that the filters leave out hides a shorter selected one. `live` and `none` do not have this limit.

## What this changes
**Operators.** Three optional list settings on the middleware that connects to LAPI: `lapiOrigins`, `lapiScenariosContaining` and `lapiScenariosNotContaining`; in `stream`, two connections to one CrowdSec with different filters need one bouncer key each.
**Admin users.** None.
**Developers.** `configuration.NewLapiDecisionFilters` is the one reader of the three settings, and `decisionscope.StreamScopeQuery` is removed.
**End users.** None.

## Merge readiness
Ready for review. 1 items remain.

Priority: P2 — operators download and enforce decisions they want left out, with only a per-router remap by origin as a workaround
Reviewed head: e41a67ac
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51334206320 |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-23-lapi-decision-filters pushed | `git` |
| OpenSpec | filter-lapi-decisions-by-origin-and-scenario | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/280 | pr-host |
| CI | build 51334206320 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51334206320 | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51334206320 |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_lapi_decision-filters](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/openspec/changes/archive/2026-12-23-filter-lapi-decisions-by-origin-and-scenario/proposal.md) — added
- [core_plugin_lapi_reclaim-key](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/openspec/changes/archive/2026-12-23-filter-lapi-decisions-by-origin-and-scenario/proposal.md) — modified
- [core_plugin_lapi_scope-union](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/openspec/changes/archive/2026-12-23-filter-lapi-decisions-by-origin-and-scenario/proposal.md) — modified

Completed:
- [core_plugin_lapi_decision-filters](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/openspec/specs/core_plugin_lapi_decision-filters/spec.md) — added
- [core_plugin_lapi_reclaim-key](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/openspec/specs/core_plugin_lapi_reclaim-key/spec.md) — modified
- [core_plugin_lapi_scope-union](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/openspec/specs/core_plugin_lapi_scope-union/spec.md) — modified


## Deviations from the ask
- taken: values are de-duplicated and sorted "so equivalent configurations share one connection". → two middlewares with equal filters share one decision store and keep one connection each; equivalent spellings keep one middleware's connection across a reload. — `pkg/lapi/identity.go` — the connection key includes the middleware name for every LAPI setting (`core_plugin_lapi_reclaim-key`).. Requester: not asked.


## Follow-up issues
- [ ] [Lifecycle Pester e2e fails on ~20 s timeouts with unchanged product code](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/knowledge/debt/2026-11-14-lifecycle-e2e-flaky-timeouts.md) — the lifecycle e2e test `R5 N2` fails at times, also on a branch without this change, and turns CI red.


## How this fits together
Ticket 2026-12-23-lapi-decision-filters on branch 2026-12-23-lapi-decision-filters targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/280; CI build 51334206320 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51334206320.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Two middlewares with equal filters: do they share one connection? | additive asked — optional fields in two existing payloads, keys unchanged when empty; Desired 4 | assumed — they share the decision store, not the connection. `OwnershipKey` keeps the middleware name, as `core_plugin_lapi_reclaim-key` requires. Equal filters written differently keep one middleware's connection across a reload. | explore |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/devstate/staging/2026/12/2026-12-23-lapi-decision-filters/codereview_standards.md) — 1 total, 0 pending, 1 completed
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/devstate/staging/2026/12/2026-12-23-lapi-decision-filters/codereview_nitpicks.md) — 0 total, 0 pending, 0 completed
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/devstate/staging/2026/12/2026-12-23-lapi-decision-filters/codereview_spec.md) — 1 total, 0 pending, 1 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/devstate/staging/2026/12/2026-12-23-lapi-decision-filters/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/devstate/staging/2026/12/2026-12-23-lapi-decision-filters/codereview_security.md) — 0 total, 0 pending, 0 completed
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/devstate/staging/2026/12/2026-12-23-lapi-decision-filters/codereview_performance.md) — 0 total, 0 pending, 0 completed
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/devstate/staging/2026/12/2026-12-23-lapi-decision-filters/codereview_dead.md) — 0 total, 0 pending, 0 completed
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-23-lapi-decision-filters/devstate/staging/2026/12/2026-12-23-lapi-decision-filters/codereview_coverage.md) — 1 total, 0 pending, 1 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 2 added / 4 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | e41a67ac229801c0c08c37c0ae3f9dc182d8680e | Card must match the branch you measured |

### Stored data model
- Redis decision cache (`lapiRedisEnabled`): no field added, modified or removed. The key prefix (`SessionHex`) of a connection with decision filters includes those filters, so it starts its own set of keys. Without filters the prefix is the same. No migration is needed.
