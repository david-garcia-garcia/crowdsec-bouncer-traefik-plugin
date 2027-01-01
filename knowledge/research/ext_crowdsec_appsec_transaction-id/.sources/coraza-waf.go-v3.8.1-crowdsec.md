---
url: https://github.com/crowdsecurity/coraza/blob/v3.8.1-crowdsec.20261110/internal/corazawaf/waf.go
title: Coraza fork waf.go (transaction id becomes UNIQUE_ID)
fetched: 2026-12-21
authority: source
ref: github.com/crowdsecurity/coraza/v3@v3.8.1-crowdsec.20261110:internal/corazawaf/waf.go
---

crowdsec v1.8.3 go.mod line 283: replace github.com/corazawaf/coraza/v3 => github.com/crowdsecurity/coraza/v3 v3.8.1-crowdsec.20261110.

newTransaction (line 204-206): tx.id = opts.ID.
Line 285: tx.variables.uniqueID.Set(tx.id).
