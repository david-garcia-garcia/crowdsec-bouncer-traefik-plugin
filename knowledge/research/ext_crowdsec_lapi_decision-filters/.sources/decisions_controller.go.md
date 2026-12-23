---
url: https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/apiserver/controllers/v1/decisions.go
title: Decision endpoints pass the query string
fetched: 2026-12-23
authority: source
ref: github.com/crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7:pkg/apiserver/controllers/v1/decisions.go
---

- `GetDecision`: `QueryDecisionWithFilter(ctx, gctx.Request.URL.Query())`.
- `StreamDecision`: `filters := gctx.Request.URL.Query()`; the same map goes to the active query and to the expired query that fills `deleted`.
- A delta sends active rows with id above the bouncer's stream cursor.
