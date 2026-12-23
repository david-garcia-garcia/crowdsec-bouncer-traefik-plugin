# Tasks

## 1. Settings, normalization and validation

- [x] 1.1 Add `LapiOrigins`, `LapiScenariosContaining` and `LapiScenariosNotContaining` to `Config` and `New` in `pkg/configuration/configuration.go` (JSON `lapiOrigins`, `lapiScenariosContaining`, `lapiScenariosNotContaining`, `omitempty`, default `[]string{}`); verify with a unit test of the defaults
- [x] 1.2 Add `pkg/configuration/lapi_decision_filters.go`: the canonical lists, the known origins, and the unknown-origin lookup (`crowdsec/` plus a non-empty name is not unknown); verify with table tests for comma split, trim, blank words, known-origin case, scenario lowercase, de-duplication, sort, only-blank lists, `crowdsec/my-Profile`, `crowdsec/`, `CrowdSec/x`, and that the input slices are not modified
- [x] 1.3 Reject `lists:<name>` in `validateLapiWhenEnabled`, before the `alone` branch; verify with tests for `stream`, `live`, `none`, `alone`, another case, an entry with a comma, the message text, plain `lists` accepted, and `lapiEnabled: false` accepted

## 2. Connection and store identity

- [x] 2.1 Add the one function in `pkg/lapi` that returns the filters a connection sends (empty in `alone`), and the three `omitempty` fields in `ownership` and `streamSession` filled from it; verify that each filter alone changes `SessionHex` and `OwnershipKey` in `stream`, `live` and `none`, that equivalent spellings keep both, and that `alone` keeps both
- [x] 2.2 Guard the unchanged keys: with no filter and with blank-only filters, `SessionHex` and `OwnershipKey` equal the hash of a test payload struct without the filter fields (the pattern of `preKnobStreamSession` in `pkg/lapi/zzz_remediation_fallback_identity_test.go`; `OwnershipKey` gets its first such guard); verify that removing `omitempty` makes the test fail, then restore it

## 3. Requests and warnings

- [x] 3.1 Add `pkg/lapi/decision_query.go` with the word-list encoder and the precomputed scopes value and filter suffix; use them in `New` and `streamQuery`, and remove `decisionscope.StreamScopeQuery` with its assertion in `pkg/decisionscope/zzz_lookup_test.go`; verify by parsing the query with `net/url` for words with `&`, `#`, `+`, `%`, `=` and a space, in filters and in scopes, and by comparing the exact string `startup=true&scopes=ip,range` when nothing is set
- [x] 3.2 Append the filter suffix once in `queryLiveDecisions`; verify against an `httptest` LAPI, in `live` and in `none`, that the IP query and the header-scope query both carry the filters, and that without filters the IP query is exactly `ip=<address>`
- [x] 3.3 Verify against an `httptest` LAPI that the stream request carries the filters with `startup=true` and with `startup=false`, and that the `alone` query is only `startup=<bool>`
- [x] 3.4 Log the two warnings in `lapi.New`; verify with a captured logger: one WARN naming all unknown origins, none for known origins or `crowdsec/<name>`, only the "ignored" WARN in `alone`, none without filters, and no second WARN when `Open` reuses the connection

## 4. Operator and developer docs

- [x] 4.1 `docs/configuration.md`: the three settings in the sample YAML and in the LAPI reference, next to `lapiStreamScopes`. State the values and their matching (exact origin, scenario substring in any case, any word of a list, all three combined), the known origins and `crowdsec/<name>`, the `lists:<name>` error and how to select one blocklist, that `alone` ignores them, the difference from `bouncerOriginBasedDecisionRemap` (what the connection downloads, against what one router does with a decision), and a link back from that setting; verify that every statement matches a spec scenario or the research packet
- [x] 4.2 In the same section, state the three limits of `stream`: a longer filtered-out decision hides a shorter selected one with the same scope, value and type; after the longer one is deleted, the shorter one arrives only with the next full download; a selected decision that is deleted while a longer filtered-out one is active stays enforced until it ends. Recommend `live` or `none` when that matters; verify that the three limits match points 1 to 3 of the research packet
- [x] 4.3 `docs/middleware-architecture.md`: two connections to one engine with different filters need two bouncer keys, one per distinct filter. `docs/how-it-works.md`: the filters in the row of LAPI connection settings and in the list of what starts an empty store. `docs/how-to/community-ban-as-captcha.md`: one line pointing to the filters for origins that should not be downloaded; verify that the links resolve
- [x] 4.4 `knowledge/devdocs`: a new `core_plugin_lapi_decision-filters.md` with its row in `index_core_plugin.md`, and updates to `core_plugin_lapi_reclaim-key.md`, `core_plugin_lapi_scope-union.md`, `core_plugin_decisionstore.md` and `core_plugin_middleware_config-validation.md`; verify with `validate-artifact-names`

## 5. End to end against a real CrowdSec

- [x] 5.1 Add `tests/e2e/real/config/dynamic/decision-filters.yml` with one `stream` and one `live` middleware (`lapiOrigins: [Console]`, `lapiScenariosNotContaining: [e2e-excluded]`), their routers in `docker-compose.test.yml`, and one unused `BOUNCER_KEY_*` each; verify that both routes answer 200 with no decision
- [x] 5.2 Add `tests/e2e/real/decision_filters.Tests.ps1`, listed in the `lapi` domain of `PesterDomains.ps1`. On each route, with three addresses: a `console` ban blocks; a `cscli` ban does not; a `console` ban with scenario `e2e-excluded` does not. Post the two filtered-out decisions before the selected one, check them only after the selected one blocks, and check that a route without filters blocks both; verify by running this file and `decision_scopes.Tests.ps1`, and by removing the filters from the dynamic file once to see the new tests fail

## 6. Integration check

- [x] 6.1 Run `go vet` and `go test` on `./pkg/configuration/... ./pkg/lapi/... ./pkg/decisionscope/...` and the root package, and `openspec validate filter-lapi-decisions-by-origin-and-scenario --strict`; verify that all pass, or that a strict warning concerns only text that already existed. The full suite runs once, at the end of code review
