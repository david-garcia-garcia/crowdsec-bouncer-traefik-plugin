---
url: https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/appsec/request.go
title: pkg/appsec/request.go at v1.8.3 (transaction id and forwarded headers)
fetched: 2026-12-21
authority: source
ref: github.com/crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7:pkg/appsec/request.go
---

Lines 23-32: header names Uri, Verb, Host, Ip, Api-Key, User-Agent, Http-Version, and TransactionIDHeaderName = "X-Crowdsec-Appsec-Transaction-Id".

Lines 349-361: forwardedHeaders = the eight names above. Comment: "the X-Crowdsec-Appsec-* headers the bouncer supplies to the WAF ... must be stripped before handing the request off to Coraza so they aren't mistaken for client-supplied headers."

NewParsedRequestFromRequest:
- 591-594: transactionID := r.Header.Get(TransactionIDHeaderName); if transactionID == "" { transactionID = uuid.New().String() }. No other check.
- 597-599: for _, h := range forwardedHeaders { delete(r.Header, h) }.
- 649: ParsedRequest{ UUID: transactionID, ... }.

v1.8.2 (3d369d64eb3e9ba770ed39aedc83ffd3170aef4c) has the same logic at lines 427-429 and 438-439.
