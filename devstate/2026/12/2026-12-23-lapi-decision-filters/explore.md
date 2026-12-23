# Explore

## Concepts

### Data path

```
Config.LapiOrigins / LapiScenariosContaining / LapiScenariosNotContaining   (pkg/configuration)
   │  canonical lists: split on comma, trim, drop blanks, case, dedupe, sort
   ├── validateLapiWhenEnabled ── lists:<name> → startup error (owner only)
   ├── SessionHex   (pkg/lapi/session.go)  → DecisionStore and Redis prefix
   ├── OwnershipKey (pkg/lapi/identity.go) → reclaimed Client (also has the middleware name)
   └── lapi.New ── one WARN per connection; precomputed filter query
          ├── streamQuery        startup + scopes + filters      stream
          └── queryLiveDecisions ip=… or scope=…&value=… + filters   live, none
   alone (CAPI): not in the identity, not in the query
```

### Units this change touches

| Unit | Path | Job in this change |
|---|---|---|
| `Config`, `New` | `pkg/configuration/configuration.go` (struct near 210, defaults near 479) | three `[]string` fields, default `[]string{}`, JSON `lapiOrigins`, `lapiScenariosContaining`, `lapiScenariosNotContaining` (`omitempty`, like `LapiStreamScopes`) |
| canonical lists | new `pkg/configuration/lapi_decision_filters.go`, beside `origin_based_decision_remap.go` | the one normalizer that validation, both identities and the query use; known origins; unknown-origin lookup |
| `validateLapiWhenEnabled` | `pkg/configuration/configuration.go` 952 | rejects `lists:<name>` before the `alone` branch, so only an owner is checked |
| `Client`, `New` | `pkg/lapi/client.go` (fields near 71, `New` 161-190) | stores the encoded filter query; logs the warnings |
| query builder | new `pkg/lapi/decision_query.go` | encodes a word list and builds the scopes and filter parameters |
| `streamQuery` | `pkg/lapi/client_decisions.go` 26 | uses the builder; one caller, `client_stream.go` 127 |
| `queryLiveDecisions` | `pkg/lapi/client_decisions.go` | appends the filters once; both live queries (`client_live.go` `handleNoStreamCache`, `mergeLiveScope`) pass through it |
| `ownership`, `ownershipFrom` | `pkg/lapi/identity.go` | three `omitempty` fields; empty in `alone` |
| `streamSession`, `sessionFrom` | `pkg/lapi/session.go` | same three fields, in `stream`, `live` and `none` |
| `StreamScopeQuery` | `pkg/decisionscope/lookup.go` 99 | one non-test caller (`client.go` 161). Unused once the builder encodes `CanonicalStreamScopes`: remove it with its assertion in `zzz_lookup_test.go` 61 |

`identity` / `IdentityHex` / `Key` stay as they are: no caller outside tests, and `Key` already contains `SessionHex`.

Call sites (searched `pkg/`, `plugin.go`, root tests, `tests/`): `streamQuery` 1 plus 2 in tests; `StreamScopeQuery` 1 plus 1 in tests; `queryLiveDecisions` 2. No signature with other callers changes.

### Tests, docs and specs

- Identity tests: no test holds a literal hash. `pkg/lapi/zzz_remediation_fallback_identity_test.go` compares `SessionHex` with a struct that has no newer fields (`preKnobStreamSession`), so it fails if an empty filter is serialized. Extend that pattern. `OwnershipKey` has no such guard: add one. `zzz_session_test.go`, `zzz_severance_test.go`, `zzz_decisionstore_test.go` compare keys with each other.
- Query tests: `pkg/lapi/zzz_scopeunion_test.go` (raw query by substring), `zzz_failure_action_test.go` (`testLiveScopeLAPI`, a live LAPI that reads `ip=` and `scope=`).
- Config tests: `pkg/configuration/zzz_lapi_remediation_fallback_test.go` is the shape for defaults and validation.
- Mock e2e: `tests/e2e/mock/mocklapi/main.go` ignores the three parameters and `scopes`. It would prove nothing about LAPI's matching without reimplementing it. `scenarios/scope-headers` covers that the encoded `scopes` still works.
- Real e2e: `Add-TestOriginDecision` in `tests/e2e/real/TestUtils.ps1` already posts a decision with a chosen origin and scenario. `[]string` settings live in the file provider: `config/dynamic/dynamic-scopes.yml` is the pattern. A new stream middleware needs its own `BOUNCER_KEY_*` in `docker-compose.test.yml` and a whoami router label. A new `*.Tests.ps1` must be listed in `PesterDomains.ps1` (domain `lapi`); a new context in `decision_scopes.Tests.ps1` needs no listing.
- Docs: `docs/configuration.md` (sample YAML near 212, LAPI reference near 584-600, link from `bouncerOriginBasedDecisionRemap` near 488), `docs/how-it-works.md` 65 (settings of the connection) and 80 (what starts an empty store), `docs/how-to/community-ban-as-captcha.md` (one line: remap per router against filter per connection), `docs/middleware-architecture.md` 135 (two filters on one engine need two bouncer keys).
- Specs: a new `core_plugin_lapi_decision-filters`; deltas on `core_plugin_lapi_reclaim-key` (what is in each key) and `core_plugin_lapi_scope-union` (encoding of `scopes=`).
- Devdocs: `core_plugin_lapi_reclaim-key.md`, `core_plugin_lapi_scope-union.md`, `core_plugin_middleware_config-validation.md`, `core_plugin_decisionstore.md`, and a new packet for the filters.

### Reproduce

Ran against containers of `crowdsecurity/crowdsec:v1.8.3` and `:v1.7.8` (SQLite, no CAPI), started and removed by this phase. Both versions gave the same results. Commands and full output: `knowledge/research/ext_crowdsec_lapi_decision-filters/.sources/runtime-probe.md`. This probes LAPI with the queries the change will send; the plugin itself was not run.

Setup: `cscli` ban of 1h and `CAPI` ban of 24h on `203.0.113.1`, `cscli` ban of 1h on `203.0.113.2`.

```
GET /v1/decisions/stream?startup=true&scopes=ip,range&origins=cscli
    new=[cscli 203.0.113.2]                      203.0.113.1 is missing
GET /v1/decisions?ip=203.0.113.1&origins=cscli
    [cscli 203.0.113.1 1h]                       live returns it
DELETE the CAPI decision, then
GET …stream?startup=false&…&origins=cscli        new=[]   (twice)
GET …stream?startup=true&…&origins=cscli         new=[203.0.113.1, 203.0.113.2]
```

1. **The claimed limit is confirmed** in `stream`, at startup and in a delta. `live` does not have it. A decision of another type is not hidden.
2. **Follow-on, after a deletion: lost until the next full download.** No delta delivers the shorter decision. The plugin asks for `startup=true` only on a new store or after the stream was marked unhealthy (`streamStartup`), so this can last until the decision ends.
3. **Follow-on, after expiry: it cannot happen.** The hidden decision ends before the longer one. Inferred from the rule, not run.
4. **Related limit, not in the requirement: a lifted ban can stay.** A selected 1h decision was delivered, a filtered-out 24h one arrived, the selected one was deleted: `deleted` stayed empty in every delta. By reading `fetchAndApplyStreamDecisions`, the store then keeps the ban until its original end. LAPI's rule also does this without filters (deleting a 24h decision while a 1h one remains reports nothing), so the filters do not create it, but with them no selected decision is left behind the ban.

### Unknowns of the requirement, settled

| Unknown | Answer | Evidence |
|---|---|---|
| Blank word in `scenarios_not_containing` | matches every scenario, so it excludes every decision; in `scenarios_containing` it cancels the filter | ran |
| Blank `origins=` | matches nothing. An empty list must not be sent | ran |
| Known origins and case | `cscli`, `crowdsec`, `console`, `cscli-import`, `lists`, `CAPI`, `remediation_sync`; exact match. `crowdsec/<origin>` also exists for profiles that set an origin | list read; exact match ran on SQLite, read for MySQL, inferred for PostgreSQL |
| Encoded comma | split after decoding, in all four parameters | ran |
| Repeated parameter | only the first is read, so a list must be one parameter | ran |
| Same parameters on both endpoints, both versions | yes | ran |
| Scenario case | insensitive substring; `%` and `_` are literal | ran on SQLite, read for the others |
| Several words | any word, in each parameter. The parameters are ANDed | ran |
| With `ip=`, `scope=`/`value=`, `scopes=` | ANDed | ran |
| Stream `deleted` | filtered the same way. A deleted decision of a filtered-out origin is not reported, so it cannot clear a stored one | ran |

### Outside facts

`knowledge/research/ext_crowdsec_lapi_decision-filters` (new), `ext_crowdsec_lapi_stream-cursor`, `ext_crowdsec_decisions_scopes`.

## Decisions

- One normalizer in `pkg/configuration`; validation, identities and the query all read its result. Rejected: normalizing in `pkg/lapi` only, because validation cannot import it.
- One query builder in `pkg/lapi`, precomputed in `New`. Rejected: building per request (live runs on the request path).
- Each word is escaped and words are joined with a literal `,`. LAPI reads it like `%2C`, and a configuration without filters sends the bytes it sends today (`scopes=ip,range`). Rejected: escaping the joined list, which changes every stream request.
- Origins keep their spelling unless they equal a known origin in another case. Scenario words are lowercased, because LAPI lowercases them.
- Warnings are logged in `lapi.New`, which runs once per connection. Rejected: `ValidateParams`, which runs for every middleware on every reload.
- Filters are in `SessionHex` for `live` and `none` too: `live` caches filtered answers.
- Live contract: `core_plugin_lapi_reclaim-key`, `core_plugin_lapi_scope-union`. Not affected: `core_plugin_lapi_origin-based-decision-remap`.

## Open questions

- Q: Two middlewares with equal filters: do they share one connection?
  Rank: additive asked — optional fields in two existing payloads, keys unchanged when empty; Desired 4
  Decision: assumed — they share the decision store, not the connection. `OwnershipKey` keeps the middleware name, as `core_plugin_lapi_reclaim-key` requires. Equal filters written differently keep one middleware's connection across a reload.
  By: explore
- Q: What does `alone` do with a filter?
  Rank: additive incidental — new branch in new code; the requirement only says the filters are not sent there
  Decision: assumed — it ignores it. The filters stay out of both keys, as `liveGatePeriodSecs` does, and one WARN at connection start says so. Precedent for the WARN: `warnBufferedFailureAction` in `pkg/ratelimit/client.go`. Other LAPI settings that `alone` ignores log nothing, but here the operator would get more bans than configured. Adding a filter to a running `alone` connection does not reopen it, so the WARN appears at the next start.
  By: explore
- Q: Is `lists:<name>` rejected when `lapiEnabled` is false?
  Rank: additive asked — new check; Desired 3
  Decision: assumed — no. The check runs in `validateLapiWhenEnabled`, like the LAPI URL and key checks, so a subscriber's unused settings do not stop startup. An owner is checked in every mode, `alone` included. The prefix is matched in any case and after the comma split. The message points to `lists` plus `lapiScenariosContaining: [<name>]`, which selects that list but also filters every other origin by the same word.
  By: explore
- Q: A comma inside one `lapiStreamScopes` entry (`country,username`)?
  Rank: bounded asked — changes how `streamQuery` writes `scopes=`; 1 call site plus 2 in tests, searched `pkg/`, `plugin.go`, root tests; Desired 5
  Decision: assumed — no change in effect. LAPI splits it with or without encoding, and the client still covers only the combined name, so those decisions are downloaded and skipped, and a router that maps them gets the missing-scope WARN. Splitting the entry would change `SessionHex` for that configuration and is out of scope.
  By: explore
- Q: Is `crowdsec/<origin>` a known origin?
  Rank: additive asked — new lookup; Desired 3
  Decision: resolved — it is legitimate, so it is kept as written and is not named in the unknown-origin WARN. CrowdSec builds it as `crowdsec` + `/` + the origin set in the profile (`pkg/csprofiles/csprofiles.go` at v1.8.3; `ext_crowdsec_lapi_decision-filters`). The match is the exact lowercase prefix `crowdsec/` plus a non-empty name; `crowdsec/` alone and another case such as `CrowdSec/x` are kept and do get the WARN.
  By: propose
- Q: Which stream limits do the docs state?
  Rank: additive asked — new text; Desired 6
  Decision: assumed — the confirmed one, plus its two consequences: a decision uncovered by a deletion arrives only with the next full download, and a selected decision deleted while a longer filtered-out one is active stays enforced until it ends. The docs recommend `live` or `none` when that matters. The requirement asks only for the first; its wording is correct.
  By: explore
- Q: Two middlewares on one engine with different filters and the same bouncer key?
  Rank: additive incidental — documentation of an existing rule
  Decision: resolved — LAPI keeps one stream cursor per key and address, so each would miss decisions. The plugin already logs `crowdsec lapi stream collision`. The docs say that two filters need two keys.
  By: explore
- Q: Who owns the identity facts involved?
  Rank: additive asked — reuses existing owners; Desired 4
  Decision: resolved — `pkg/lapi/session.go` and `pkg/lapi/identity.go`. No client address, user or host is derived by this change.
  By: explore
