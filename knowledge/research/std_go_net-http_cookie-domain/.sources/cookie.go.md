---
url: https://github.com/golang/go/blob/go1.25.6/src/net/http/cookie.go
title: net/http cookie.go
fetched: 2026-12-27
authority: source
ref: golang/go@go1.25.6:src/net/http/cookie.go
---

`Cookie.String`: writes `; Domain=` only when `validCookieDomain(c.Domain)`; strips one leading dot; otherwise logs `invalid Cookie.Domain %q; dropping domain attribute`.
`validCookieDomain`: `isCookieDomainName`, or an IP without `:`.
`isCookieDomainName`: letters, digits, `-`, `.`; length up to 255; label up to 63; needs one letter; no `_`.
