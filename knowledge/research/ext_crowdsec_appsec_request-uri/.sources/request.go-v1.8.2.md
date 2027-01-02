---
url: https://github.com/crowdsecurity/crowdsec/blob/3d369d64eb3e9ba770ed39aedc83ffd3170aef4c/pkg/appsec/request.go
title: pkg/appsec/request.go at v1.8.2 (URI parse)
fetched: 2026-12-20
authority: source
ref: github.com/crowdsecurity/crowdsec@3d369d64eb3e9ba770ed39aedc83ffd3170aef4c:pkg/appsec/request.go
---

NewParsedRequestFromRequest (line 442): parsedURL, err := url.Parse(clientURI). A parse error returns an error ("unable to parse url"). No scheme check and no ProtocolError type in this file.
