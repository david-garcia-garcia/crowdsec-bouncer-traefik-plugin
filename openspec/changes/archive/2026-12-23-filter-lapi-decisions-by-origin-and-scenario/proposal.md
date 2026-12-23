# Proposal

## Why

CrowdSec LAPI can filter the decisions it returns by origin and by scenario, and the plugin sends none of those parameters, so every middleware downloads and stores every decision. An installation where another bouncer (a firewall, for example) already applies some origins cannot leave them out here. `bouncerOriginBasedDecisionRemap` weakens a decision per router after the download, and nothing selects by scenario.

Upstream context: maxlerebourg/crowdsec-bouncer-traefik-plugin#473 (open), which replaces #430 (closed unmerged), and feature request #312. This is a reimplementation for this repository.

## What Changes

- Three `[]string` settings on the middleware that connects to LAPI, default empty: `lapiOrigins` (`origins`), `lapiScenariosContaining` (`scenarios_containing`) and `lapiScenariosNotContaining` (`scenarios_not_containing`).
- They are sent on the stream request, the live IP query and the live header-scope query, in `stream`, `live` and `none`. `alone` ignores them and logs one warning.
- Values are split on commas, trimmed, put in the case LAPI matches, de-duplicated, sorted and URL-encoded. Blank words are dropped.
- `lists:<name>` in `lapiOrigins` is a startup error on the middleware that connects. An origin CrowdSec does not ship is kept and logs one warning; `crowdsec/<name>` is legitimate and does not.
- The filters are part of the connection key and of the decision store identity. A configuration without filters keeps both.
- The words of `lapiStreamScopes` are URL-encoded in the stream request.

## Capabilities

### New Capabilities

- `core_plugin_lapi_decision-filters`: which decisions a LAPI connection asks for by origin and by scenario, and how the values are validated, normalized and sent.

### Modified Capabilities

- `core_plugin_lapi_reclaim-key`: the filters are in the ownership key and in `SessionHex`, except in `alone`.
- `core_plugin_lapi_scope-union`: the scope names in `scopes=` are URL-encoded; the requirement names `stream` only, because `alone` sends no `scopes=`.

## Impact

- Code: `pkg/configuration`, `pkg/lapi`, `pkg/decisionscope`.
- Docs: `docs/configuration.md`, `docs/how-it-works.md`, `docs/middleware-architecture.md`, `docs/how-to/community-ban-as-captcha.md`, and the matching `knowledge/devdocs` packets.
- Tests: unit tests in the touched packages and one real e2e file.
- No new dependency. No change to requests, connection keys or Redis keys when no filter is set.

## Out of scope

- `dedup=false`, `type`, `simulated`, `limit`/`offset`, `range`/`contains`.
- Filtering per router, and any change to `bouncerOriginBasedDecisionRemap`.
- Splitting a `lapiStreamScopes` entry that contains a comma.
