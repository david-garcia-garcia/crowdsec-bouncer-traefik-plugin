---
url: https://github.com/golang/go/blob/go1.25.6/src/net/http/h2_bundle.go
title: net/http bundled HTTP/2 server, EnableFullDuplex
fetched: 2026-12-21
authority: source
ref: golang/go@go1.25.6:src/net/http/h2_bundle.go
---

`func (w *http2responseWriter) EnableFullDuplex() error` (L6830-6833): "We always support full duplex responses, so this is a no-op." Returns nil.
