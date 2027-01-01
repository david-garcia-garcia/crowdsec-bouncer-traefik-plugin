---
url: https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/acquisition/modules/appsec/appsec_runner.go
title: pkg/acquisition/modules/appsec/appsec_runner.go at v1.8.3 (inband order and protocol-error drop)
fetched: 2026-12-20
authority: source
ref: github.com/crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7:pkg/acquisition/modules/appsec/appsec_runner.go
---

processRequest inband order (lines 170-191):
1. ProcessPreEvalRules.
2. state.RequireChallenge -> return ("serving challenge").
3. state.Outcome(request) != nil -> return ("pre_eval returned ..., skipping WAF evaluation").
4. state.DisallowedProtocolError(request) != nil -> r.dropProtocolError(...); return.
5. Body size check, then WAF evaluation.

dropProtocolError (lines 278-284): logs "protocol error %s (%s), dropping request" at warn, then AppsecRuntime.DropRequest(state, request, "protocol error: "+kind).
