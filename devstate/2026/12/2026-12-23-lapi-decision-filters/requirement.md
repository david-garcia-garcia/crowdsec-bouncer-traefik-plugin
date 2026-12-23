# Requirement
IssueKey: 2026-12-23-lapi-decision-filters

The caller spec follows in full, headings demoted one level. The grounded sections come after it.

## Filter the LAPI decisions a middleware downloads, by origin and by scenario

Origin of the ask: upstream maxlerebourg/crowdsec-bouncer-traefik-plugin#473 (open, 2026-12-23), which replaces
maxlerebourg/crowdsec-bouncer-traefik-plugin#430 (closed unmerged). Feature request: issue
maxlerebourg/crowdsec-bouncer-traefik-plugin#312. Cite all three in the card Motivation. This is a
reimplementation for this repository, not a cherry-pick.

### Problem
CrowdSec LAPI accepts `origins`, `scenarios_containing` and `scenarios_not_containing` on `GET /v1/decisions`
and `GET /v1/decisions/stream`. The plugin sends none of them, so every middleware downloads and stores every
decision. An installation where another bouncer (a firewall) already applies some origins cannot leave those out here.
`bouncerOriginBasedDecisionRemap` can weaken a decision per router by origin, but the decision is still downloaded and
stored, and nothing selects by scenario.

### Desired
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

### Out of scope
- Sending `dedup=false`. The store keeps one decision per value, so an expired short decision would delete the slot
  while a longer one is still active.
- `type`, `simulated`, `limit`/`offset`, `range`/`contains`.
- Any change to `bouncerOriginBasedDecisionRemap`.


## Current (code)
Paths are in the tree at `5bc53af7` (`origin/master`).

- The three settings: not found. The LAPI settings live in `pkg/configuration/configuration.go` (`LapiStreamScopes`, line 210; its default, line 479).
- Stream request: `pkg/lapi/client_decisions.go` `streamQuery` sends `startup=` and, for LAPI, `&scopes=`. On the CAPI route (`alone`) it sends `startup=` only.
- `scopes=` value: `pkg/decisionscope/lookup.go` `CanonicalStreamScopes` trims, lowercases, de-duplicates and sorts; `StreamScopeQuery` joins with commas. It does not split an entry on commas. `streamQuery` concatenates the result without encoding.
- Live IP query: `pkg/lapi/client_live.go` `handleNoStreamCache` sends `ip=<address>`.
- Live header-scope query: `pkg/lapi/client_decisions.go` `mergeLiveScope` sends `scope=` and `value=`, both through `url.QueryEscape`.
- Both live queries go through `queryLiveDecisions` in `pkg/lapi/client_decisions.go`, which serves `live` and `none`.
- One place that builds the query for scopes and filters: not found. The stream, IP and header-scope queries are each built where they are sent.
- Decision store identity: `pkg/lapi/session.go` `streamSession` / `SessionHex`. `streamScopes` (stream only), `redis` and `remediationFallback` are `omitempty`, so a configuration without them keeps its hash.
- Connection identity: `pkg/lapi/identity.go` `ownership` / `OwnershipKey` is the key `Open` uses and includes the middleware name. `identity` / `IdentityHex` / `Key` have no non-test caller in `pkg/` or `plugin.go`.
- Known LAPI origins list: not found. `pkg/lapi/client_metrics.go` `MetricsOrigin` turns origin `lists` plus the scenario into `lists:<name>`.
- `lists:<name>` in the remap: `pkg/bouncer/origin_based_decision_remap.go`, exact key first, then `lists` for any `lists:` origin.
- Startup errors for the LAPI owner: `pkg/configuration/configuration.go` `validateLapiWhenEnabled` (skipped when `lapiEnabled` is false) and `validateParamsRequired` (which checks `lapiRemediationFallback`).
- Startup warning for an unknown origin: not found. `ValidateParams` receives a logger.
- Documentation of `lapiStreamScopes`: `docs/configuration.md` (lines 214 and 596), `docs/how-it-works.md` (lines 65 and 80), `docs/how-to/country-or-asn.md`.

## Affected
- `pkg/configuration/configuration.go`
- `pkg/lapi/client.go`, `pkg/lapi/client_decisions.go`, `pkg/lapi/client_live.go`, `pkg/lapi/identity.go`, `pkg/lapi/session.go`
- `pkg/decisionscope/lookup.go`
- `docs/configuration.md`, `docs/how-it-works.md`
- Specs and usage docs that name `lapiStreamScopes`: `openspec/specs/core_plugin_lapi_reclaim-key/spec.md`, `openspec/specs/core_plugin_lapi_scope-union/spec.md`, `knowledge/devdocs/core_plugin_lapi_reclaim-key.md`, `knowledge/devdocs/core_plugin_lapi_scope-union.md`, `knowledge/devdocs/core_plugin_decisionstore.md`

## Out of scope
The caller's own list is in the spec above. Also not taken:
- Filtering in `alone`.
- Filtering per router. The settings belong to the middleware that owns the LAPI connection.
- Any change to `lapiStreamScopes` beyond the encoding of its value in the query.

## Unknowns
- Whether a blank word in `scenarios_not_containing` matches every scenario and excludes every decision (CrowdSec source).
- The full list of origins LAPI stores, their exact case, and whether the origin match is exact on every database CrowdSec supports.
- Whether LAPI splits an encoded comma (`%2C`) in `origins`, `scenarios_containing`, `scenarios_not_containing` and `scopes`.
- Whether `/v1/decisions` and `/v1/decisions/stream` accept the same three parameters, and from which CrowdSec version. The e2e stack runs v1.8.3 (`tests/e2e/real/config/docker-compose.test.yml`); the examples run v1.7.8.
- Whether scenario matching is case-sensitive.
- Whether the stream `deleted` list is filtered by the same parameters, and what a filtered `deleted` row means for a value the store holds.
- Whether the longest-decision limit in `stream` reproduces against a real CrowdSec container, and whether it applies to `live` and `none`.
- How several entries combine: any of them, or all of them, for each scenario parameter.

## Tensions
- **Sharing a connection.** The spec says that equivalent configurations share one connection. `OwnershipKey` includes the middleware name, so two middlewares with equal settings share the decision store but not the connection. Sorting and de-duplicating keeps one middleware's connection across an equivalent edit, and one store across middlewares.
- **`alone`.** The spec puts the filters in the identity and does not send them in `alone`. If the identity includes them in `alone`, a setting with no effect there opens a new connection and a new store. The spec does not say what `alone` does with a filter: ignore, warn or reject.
- **`lists:<name>` with `lapiEnabled: false`.** The spec asks for a startup error and does not say whether it applies to a middleware that does not own the connection. `validateLapiWhenEnabled` skips such a middleware.
- **`lapiStreamScopes` with a comma inside one entry.** `CanonicalStreamScopes` does not split it. If LAPI splits an encoded comma, the request asks for two scopes while the client covers one combined name.
