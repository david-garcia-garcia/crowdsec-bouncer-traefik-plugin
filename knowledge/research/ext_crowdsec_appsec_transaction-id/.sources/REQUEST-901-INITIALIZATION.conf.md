---
url: https://github.com/corazawaf/coraza-coreruleset/blob/415b1017abdc/rules/%40owasp_crs/REQUEST-901-INITIALIZATION.conf
title: CRS 4 REQUEST-901-INITIALIZATION.conf (sampling)
fetched: 2026-12-21
authority: source
ref: github.com/corazawaf/coraza-coreruleset@v0.0.0-20240226094324-415b1017abdc:rules/@owasp_crs/REQUEST-901-INITIALIZATION.conf
---

901400: SecRule TX:sampling_percentage "@eq 100" -> skipAfter:END-SAMPLING.
901410: SecRule UNIQUE_ID "@rx ^[a-f]*([0-9])[a-f]*([0-9])" with t:sha1,t:hexEncode, capture -> setvar TX.sampling_rnd100=%{TX.1}%{TX.2}.
901450: SecRule TX:sampling_rnd100 "!@lt %{tx.sampling_percentage}" -> ctl:ruleRemoveByTag=OWASP_CRS ("Sampling: Disable the rule engine ...").
