# LAPI decision filters

## Language

**Decision filters**:
The three lists of a LAPI connection that select which decisions CrowdSec returns: `lapiOrigins` (`origins`), `lapiScenariosContaining` (`scenarios_containing`), and `lapiScenariosNotContaining` (`scenarios_not_containing`). In code, `configuration.LapiDecisionFilters`.
_Avoid_: `bouncerOriginBasedDecisionRemap` (what one router does with a stored decision), `lapiCapiScenarios`, a filter per router

**Canonical word**:
One filter word after the comma split and trim: a known origin in the CrowdSec spelling, any other origin as written, a scenario word in lowercase. Each list is de-duplicated and sorted. Blank words are dropped.
_Avoid_: the raw YAML entry, a blank word in a query

**Unknown origin**:
A `lapiOrigins` word that CrowdSec neither ships nor builds from a profile (`crowdsec/<name>`, exact lowercase prefix, non-empty name). It is sent as written and logged once.
_Avoid_: rejecting it, `lists:<name>` (that one is a startup error)

## Overview

How a `lapi.Client` asks CrowdSec for part of the decisions. Spec: `core_plugin_lapi_decision-filters`. What LAPI does with each parameter: `knowledge/research/ext_crowdsec_lapi_decision-filters/notes.md`. `stream`, `live`, and `none` send the filters; `alone` (CAPI) does not.

## How to use

- Read the filters only through `configuration.NewLapiDecisionFilters(cfg)`. It does not modify `cfg`. Validation, the identities, the query, and the WARN share it.
- Inside `pkg/lapi`, use `sentDecisionFilters(cfg)` for what a connection sends: the canonical lists in `stream`, `live`, and `none`, empty lists in `alone`. `ownershipFrom`, `sessionFrom`, and `New` all call it (`core_plugin_lapi_reclaim-key.md`).
- `New` encodes the filters once (`encodeDecisionFilters`) into `decisionFilterQuery`: empty, or `&origins=…&scenarios_containing=…&scenarios_not_containing=…` with only the set ones. `streamQuery` appends it on the LAPI route; `queryLiveDecisions` appends it once for the IP query and the header-scope query.
- Encode a word list with `encodeQueryWords`: each word through `url.QueryEscape`, joined with a literal comma.
- `warnDecisionFilters` logs the filter WARN lines once per connection, from `New`. In `alone`, only `MsgDecisionFiltersIgnored`, when a filter has a word. In the other modes, `MsgUnknownOrigins` with the names in `origins`, and in `stream` also `MsgStreamFiltersHideDecisions` when a filter has a word. A reload that reuses the connection logs nothing.
- When CrowdSec ships a new origin, add it to `knownLapiOrigins`. Until then the exact spelling works and only the WARN is wrong.

## Pattern snippet

```go
filters := sentDecisionFilters(cfg)
suffix := encodeDecisionFilters(filters)
```

## Key files

- `pkg/configuration/lapi_decision_filters.go`
- `pkg/lapi/decision_query.go`
- `pkg/lapi/identity.go` (`sentDecisionFilters`)
- `pkg/lapi/client.go` (`warnDecisionFilters`)
- `pkg/lapi/client_decisions.go`

## Gotchas

- Never send an empty parameter: `origins=` returns no decision, and an empty `scenarios_not_containing=` excludes every decision.
- Never repeat a parameter: LAPI reads only the first value.
- LAPI splits after decoding, so `%2C` separates like a comma and a word cannot contain one.
- The stream keeps only the longest decision per scope, value, and type, and picks it before the filters. A longer filtered-out decision hides a shorter selected one; after the longer one is deleted, the shorter one arrives only with `startup=true`; a selected decision deleted while a longer filtered-out one is active is not reported as deleted. `live` and `none` have none of this. `docs/configuration.md` states the three limits, and `MsgStreamFiltersHideDecisions` warns once per `stream` connection with filters. The LAPI fix is crowdsecurity/crowdsec#4883 (open on 2026-12-24); when a CrowdSec release ships it, the docs and the WARN must name the version that lifts the limit.
- Two `stream` connections to one engine with different filters need two bouncer keys: CrowdSec keeps one cursor per key and address.
