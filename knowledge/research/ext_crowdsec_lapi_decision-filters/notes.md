# LAPI decision filters

What `origins`, `scenarios_containing` and `scenarios_not_containing` select on `GET /v1/decisions` and `GET /v1/decisions/stream`, and what the stream leaves out because it keeps only the longest decision.

Fetched: 2026-12-23. Pins: `crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7` (v1.8.3) and `@632274597a88a6b01ed41c0e6affca0f87ff26df` (v1.7.8). Both behave the same on every point below. Each point marked (run) was also observed on containers of both versions with SQLite: `.sources/runtime-probe.md`.

## Where the filters apply

- Both endpoints pass the whole query string to `applyDecisionFilter`, so they accept the same three parameters. ([decisions.go](https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/apiserver/controllers/v1/decisions.go), extract `.sources/decisions_controller.go.md`) (run)
- Every parameter adds one AND condition. The filters combine with `ip=`, `scope=` + `value=` and `scopes=`. ([decisionfilter.go](https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/database/decisionfilter.go), extract `.sources/decisionfilter.go.md`) (run)
- The stream `deleted` list goes through the same filter: a deleted decision of a filtered-out origin is not reported. ([decisions.go](https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/database/decisions.go), extract `.sources/decisions_db.go.md`) (run)

## Values

- Only the first value of a repeated parameter is read (`value[0]`). `origins=a&origins=b` is `origins=a`. (run)
- The list is split on `,` after URL decoding, so `%2C` separates like `,`. `scopes` too. A word cannot contain a comma. (run)
- Words are not trimmed: `CAPI, cscli` looks for the origin ` cscli`. (run)
- `origins`: exact match, any of the words (`OriginIn`). `capi` does not match `CAPI`; an empty `origins=` matches nothing. (run) Case-sensitivity on MySQL and PostgreSQL is read, not run: ent creates MySQL tables with the `utf8mb4_bin` collation (`entgo.io/ent@v0.14.6` `dialect/sql/schema/mysql.go`); PostgreSQL compares exactly by default (authority: inference).
- `scenarios_containing`: any of the words, as a case-insensitive substring. `%` and `_` are literal. (run)
- `scenarios_not_containing`: excludes a decision whose scenario contains any of the words, case-insensitive. (run)
- A blank word matches every scenario. In `scenarios_containing` it cancels the filter; in `scenarios_not_containing` (`http,` or an empty value) it excludes every decision. (run)

## Origins

`types.GetOrigins()`: `cscli`, `crowdsec`, `console`, `cscli-import`, `lists`, `CAPI`, `remediation_sync`. ([constants.go](https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/types/constants.go), extract `.sources/constants.go.md`)

- The column is a free string. A profile decision with its own `origin` is stored as `crowdsec/<origin>`. ([csprofiles.go](https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/csprofiles/csprofiles.go), extract `.sources/constants.go.md`)
- A blocklist decision has origin `lists` and the list name in `scenario`. `origins=lists:<name>` matches nothing; `origins=lists&scenarios_containing=<name>` selects one list. ([decisions_service.go](https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/apiclient/decisions_service.go)) (run)

## The stream keeps the longest decision, chosen before the filter

Unless the request has `dedup=false`, the stream returns a decision only when no other row with the same scope, value and type ends later. That subquery ignores the origin and scenario filters. ([decisions.go](https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/database/decisions.go) `longestDecisionForScopeTypeValue`, extract `.sources/decisions_db.go.md`) Consequences:

1. A longer decision of a filtered-out origin hides a shorter one of a selected origin, at `startup=true` and in later deltas. A different type is not hidden. (run)
2. When the longer decision is deleted, no delta delivers the shorter one: its id is behind the cursor. The next `startup=true` does. (run) Expiry of the longer one cannot uncover it, because the shorter one ends first (authority: inference).
3. A deleted decision is reported in `deleted` only when no other row with the same scope, value and type ends later. So a delivered decision that is deleted while a longer one is active, filtered out or not, is never reported. The same rule applies without filters: deleting a 24h decision while a 1h one remains reports nothing. (run)

`GET /v1/decisions` (live) has no such step: it returns every active match. (run)

CrowdSec tracks the limit in [crowdsecurity/crowdsec#1552](https://github.com/crowdsecurity/crowdsec/issues/1552) and [#3373](https://github.com/crowdsecurity/crowdsec/issues/3373). [crowdsecurity/crowdsec#4883](https://github.com/crowdsecurity/crowdsec/pull/4883) applies the origin and scenario filters inside the dedup subquery; it was open and unmerged on 2026-12-24. Upstream review of the same behaviour: maxlerebourg/crowdsec-bouncer-traefik-plugin#473 (reproduced on CrowdSec v1.8.3).
