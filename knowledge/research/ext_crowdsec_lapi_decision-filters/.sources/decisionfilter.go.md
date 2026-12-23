---
url: https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/database/decisionfilter.go
title: applyDecisionFilter origins and scenario words
fetched: 2026-12-23
authority: source
ref: github.com/crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7:pkg/database/decisionfilter.go
---

- "origins": `decision.OriginIn(strings.Split(value[0], ",")...)`.
- "scenarios_containing": `decision.Or(ScenarioContainsFold(word)...)` over `strings.Split(value[0], ",")`.
- "scenarios_not_containing": `decision.Not(decision.Or(ScenarioContainsFold(word)...))` over the same split.
- "scopes" and "scope": split on ",", then `ip`, `range`, `country`, `as` in any case become the stored spelling; `ScopeIn`.
- "ip"/"range" set a range that `decisionIPFilter` adds at the end. Each `query.Where` is ANDed.
- No trim and no drop of blank words anywhere.
- v1.7.8 differs only by a `delete(filter, "simulated")`.
