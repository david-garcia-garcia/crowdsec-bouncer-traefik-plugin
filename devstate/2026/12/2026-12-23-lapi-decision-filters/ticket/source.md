# Filter the LAPI decisions a middleware downloads, by origin and by scenario

Origin of the ask: upstream maxlerebourg/crowdsec-bouncer-traefik-plugin#473 (open, 2026-12-23), which replaces
maxlerebourg/crowdsec-bouncer-traefik-plugin#430 (closed unmerged). Feature request: issue
maxlerebourg/crowdsec-bouncer-traefik-plugin#312. Cite all three in the card Motivation. This is a
reimplementation for this repository, not a cherry-pick.

## Problem
CrowdSec LAPI accepts `origins`, `scenarios_containing` and `scenarios_not_containing` on `GET /v1/decisions`
and `GET /v1/decisions/stream`. The plugin sends none of them, so every middleware downloads and stores every
decision. An installation where another bouncer (a firewall) already applies some origins cannot leave those out here.
`bouncerOriginBasedDecisionRemap` can weaken a decision per router by origin, but the decision is still downloaded and
stored, and nothing selects by scenario.

## Desired
1. Three new settings on the middleware that owns the LAPI connection, all `[]string`, default empty (no filter,
   and the requests sent are the same as today):
   - `lapiOrigins` -> `origins`
   - `lapiScenariosContaining` -> `scenarios_containing`
   - `lapiScenariosNotContaining` -> `scenarios_not_containing`
2. They apply in `stream`, `live` and `none`, on the stream request, the live IP query and the live header-scope
   query. `alone` reads CAPI, not LAPI: they are not sent there.
3. Value handling:
   - Query values are URL-encoded, so `&`, `#`, `+` or a space cannot change the query.
   - Entries are split on commas (LAPI splits on commas even when encoded), trimmed, and blank words dropped. A blank
     word in `scenarios_not_containing` reportedly matches every scenario and would exclude every decision: verify in
     CrowdSec source.
   - Known origins take LAPI's own case (`capi` -> `CAPI`), because LAPI matches origins exactly. Take the list of
     known origins from CrowdSec source.
   - An unknown origin is kept and logs one warning at startup. It does not stop startup.
   - `lists:<name>` in `lapiOrigins` is a startup error with a clear message: LAPI's origin is `lists`, and the
     `lists:<name>` spelling belongs to `bouncerOriginBasedDecisionRemap`.
   - Values are de-duplicated and sorted, so equivalent configurations share one connection.
4. The filters are part of the identity of the LAPI connection and of the decision store (`pkg/lapi/identity.go`,
   `pkg/lapi/session.go`): two different filters must never share stored decisions, in memory or Redis. A
   configuration without filters keeps the identity it has today.
5. `lapiStreamScopes` is concatenated into the stream query without encoding (`streamQuery` in
   `pkg/lapi/client_decisions.go`). Encode it in the same change. One place builds the query for scopes and filters.
6. Documentation of the three settings (`docs/configuration.md` and wherever its sibling `lapiStreamScopes` is
   documented), including how they differ from `bouncerOriginBasedDecisionRemap`, and this limit: in `stream`, LAPI by
   default sends only the longest decision per scope, value and type, and picks it before applying the filter. A longer decision from
   a filtered-out origin therefore hides a shorter one from a selected origin. (Read in CrowdSec master
   `pkg/database/decisions.go` `longestDecisionForScopeTypeValue`; not yet reproduced at runtime. Explore should
   confirm it against a real CrowdSec container if practical.)

## Out of scope
- Sending `dedup=false`. The store keeps one decision per value, so an expired short decision would delete the slot
  while a longer one is still active.
- `type`, `simulated`, `limit`/`offset`, `range`/`contains`.
- Any change to `bouncerOriginBasedDecisionRemap`.
