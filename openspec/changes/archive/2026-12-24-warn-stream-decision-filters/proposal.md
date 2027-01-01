# Proposal

## Why

In `stream`, LAPI keeps the longest decision per value and type before it applies `origins`, `scenarios_containing` and `scenarios_not_containing`. A longer decision the filters leave out hides a shorter one they select, so a banned IP can go unblocked. `docs/configuration.md` states the limit, but an operator who sets filters in `stream` gets no sign of it in the log.

Upstream context: the review of maxlerebourg/crowdsec-bouncer-traefik-plugin#473 asked for a startup warning. The LAPI fix is crowdsecurity/crowdsec#4883 (open), for crowdsecurity/crowdsec#1552 and #3373.

## What Changes

- A `stream` connection with any filter word logs one WARN, `crowdsec lapi stream decision filters can hide decisions`, when it opens. It is logged in addition to the unknown-origin WARN.
- `live`, `none`, `alone` and blank-only filters do not log it. A reload that reuses the connection logs nothing.
- The docs name the WARN and the CrowdSec issue.

## Capabilities

### Modified Capabilities

- `core_plugin_lapi_decision-filters`: new requirement "Stream filters log one warning".

## Impact

- `pkg/lapi/client.go` (`warnDecisionFilters`, `MsgStreamFiltersHideDecisions`), `pkg/lapi/zzz_decision_query_test.go`.
- `docs/configuration.md`, `knowledge/devdocs/core_plugin_lapi_decision-filters.md`, `knowledge/research/ext_crowdsec_lapi_decision-filters/notes.md`.
- No setting, request or identity change.
