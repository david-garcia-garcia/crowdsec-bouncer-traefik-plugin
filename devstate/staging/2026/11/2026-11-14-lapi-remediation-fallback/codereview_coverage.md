# Test coverage

1. [judgement] Edge case untested — `pkg/lapi/zzz_allow_decision_type_test.go:30` — the `allow` tests drive Ip-scope stream rows and the live pick only; no `allow` row on a header-mapped scope or a Range
   Fix: Add `allow` header-scope and Range rows to `TestStreamNewAllowTypeFollowsFallback`, or skip with why
   Status: skipped
   Argument: Judgement, not applied unattended. Header-scope and Range rows go through the same `ingestRemediationKind` / `deletedTypeClearsStore` calls with no type-name branch; `TestStreamNewUnknownTypeFollowsFallback` and `TestStreamDeletedUnknownTypeFollowsFallback` prove those shapes per fallback with `throttle`, and the `allow` short-circuit mutation is caught by the Ip-scope `allow` tests.
