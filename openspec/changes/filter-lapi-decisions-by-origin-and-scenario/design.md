# Design

## Context

See `proposal.md` for the motivation. What LAPI does with each parameter was run against CrowdSec 1.8.3 and 1.7.8 and is recorded in `knowledge/research/ext_crowdsec_lapi_decision-filters/notes.md`. The points that shape the design:

- LAPI reads only the first value of a repeated parameter and splits it on commas after decoding, so a word cannot contain a comma and a list is one parameter.
- Origins match exactly. Scenario words match as a case-insensitive substring. Words are not trimmed, and a blank word matches every scenario.
- A profile that sets an origin stores the decision as `crowdsec/<origin>` (`pkg/csprofiles/csprofiles.go`).

## Goals / Non-Goals

**Goals:**

- One normalizer, read by validation, both identities and the query.
- One place that builds the scopes and filter parameters.
- The same bytes on the wire, and the same keys, when no filter is set.

**Non-Goals:**

- Working around the longest-decision rule of the LAPI stream. The docs state its effects.
- Moving `ip=`, `scope=` and `value=` into the new builder.

## Decisions

### Normalizer: `pkg/configuration/lapi_decision_filters.go`

A struct with the three canonical lists, and one function that builds it from the `Config`. It lives in `pkg/configuration` because validation needs it and cannot import `pkg/lapi`. The same file holds the known origins, the `lists:` check, and the lookup of unknown origins. The input `Config` is not rewritten.

`crowdsec/<name>` is recognized by the exact lowercase prefix `crowdsec/` plus at least one character. Another case (`CrowdSec/x`) is kept as written and is named in the warning, because LAPI matches it exactly and CrowdSec never stores it.

Alternative: normalize in `pkg/lapi`. Rejected, since validation would need a second parser for `lists:`.

### Mode rule: one function in `pkg/lapi`

`pkg/lapi` asks one function for the filters a connection sends: the canonical lists in `stream`, `live` and `none`, and empty lists in `alone`. `ownershipFrom`, `sessionFrom` and `New` all call it, so the keys and the query cannot disagree. This is the shape of `liveGatePeriodSecs`.

### Identity: three `omitempty` fields in each payload

`ownership` and `streamSession` each get `origins`, `scenariosContaining` and `scenariosNotContaining`, all `omitempty`, so a configuration without filters keeps its hashes. `live` and `none` need the filters in `SessionHex` too, because `live` caches filtered answers. `identity` / `IdentityHex` stay as they are: `Key` already contains `SessionHex`, and nothing outside tests calls it.

### Query builder: `pkg/lapi/decision_query.go`

- One helper escapes each word with `url.QueryEscape` and joins the words with a literal `,`. LAPI reads `,` and `%2C` alike, and the literal comma keeps `scopes=ip,range` byte for byte. Escaping the joined list was rejected because it would change every stream request.
- `New` precomputes the `scopes=` value and the filter suffix (`""`, or `&origins=…&scenarios_containing=…&scenarios_not_containing=…` in that order). Building per request was rejected: live queries run on the request path.
- `streamQuery` appends both on the LAPI route and neither on the CAPI route. `queryLiveDecisions` appends the suffix once, which covers the IP and the header-scope query.
- `decisionscope.StreamScopeQuery` has no caller left and is removed with its assertion.

### Warnings: in `lapi.New`

`New` runs once per connection, so a reload that reuses the connection is silent. `ValidateParams` runs for every middleware on every reload and was rejected. In `alone` only the "ignored" warning is logged: an unknown origin has no effect there.

### e2e: real CrowdSec only

The mock LAPI ignores the parameters, and teaching it to filter would only test the mock. A new Pester file uses `Add-TestOriginDecision`, one stream and one live middleware, each with its own bouncer key. Selected and filtered-out decisions use different addresses, so the longest-decision rule cannot interfere.

The filtered-out address must also be shown to be banned by a route without filters; otherwise a decision that never reached LAPI would pass the test.

## Risks / Trade-offs

- [In `stream`, a longer decision of a filtered-out origin hides a shorter selected one] → documented, with `live` or `none` as the alternative.
- [In `stream`, after the longer decision is deleted, the shorter one arrives only with the next full download] → documented.
- [In `stream`, a selected decision deleted while a longer filtered-out one is active stays enforced until it ends] → documented.
- [Two connections with different filters and one bouncer key miss each other's changes] → documented as one key per distinct filter; `crowdsec lapi stream collision` already warns.
- [A typo in an origin selects nothing, so fewer clients are blocked than expected] → the unknown-origin warning.
- [The known-origin list ages when CrowdSec adds one] → the new origin still works when spelled exactly; only the warning is wrong.

## Migration Plan

Additive. Without filters, the requests, connection keys and Redis keys stay the same. Setting or changing a filter opens a new connection and an empty store, which the next stream request fills. A rollback ignores the settings and uses the store of the configuration without filters.
