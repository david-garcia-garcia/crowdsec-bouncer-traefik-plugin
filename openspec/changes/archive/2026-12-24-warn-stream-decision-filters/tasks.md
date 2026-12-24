# Tasks

- [x] 1.1 Log `MsgStreamFiltersHideDecisions` from `warnDecisionFilters` in `stream` when a filter has a word; verify in `TestOpen_DecisionFilterWarnings` that it is logged once with known origins, with a scenario only and next to the unknown-origin WARN, and not in `live`, `none`, `alone`, with blank-only filters or on a second `Open`
- [x] 1.2 Assert in `TestYaegi_DecisionFilters` that a `live` connection does not log it
- [x] 1.3 Add the requirement to `openspec/specs/core_plugin_lapi_decision-filters/spec.md`; update `docs/configuration.md`, the devdocs and the research notes
