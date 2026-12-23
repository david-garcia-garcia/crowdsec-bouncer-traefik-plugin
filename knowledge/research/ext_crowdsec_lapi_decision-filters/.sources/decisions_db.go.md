---
url: https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/database/decisions.go
title: Longest decision per scope, value and type
fetched: 2026-12-23
authority: source
ref: github.com/crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7:pkg/database/decisions.go
---

- `QueryAllDecisionsWithFilters`, `QueryExpiredDecisionsWithFilters` and `QueryExpiredDecisionsSinceWithFilters` add `longestDecisionForScopeTypeValue` unless `dedup` is `false`, then call `applyDecisionFilter`.
- `longestDecisionForScopeTypeValue`: NOT EXISTS a row with equal value, type and scope and a greater `until`. The only filter it reads is `simulated`.
- `QueryDecisionWithFilter` (live) calls `applyDecisionFilter` only.
- v1.7.8 writes the same rule as a LEFT JOIN, and selects a delta by `created_at > last_pull` instead of the id cursor.
