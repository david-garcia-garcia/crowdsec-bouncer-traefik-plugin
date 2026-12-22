---
url: https://github.com/golang/go/blob/go1.25.6/src/net/http/httputil/reverseproxy.go
ref: golang/go@go1.25.6:src/net/http/httputil/reverseproxy.go
title: httputil.ReverseProxy copyHeader
fetched: 2026-12-22
authority: source
---

L294-300 `copyHeader(dst, src)` calls `dst.Add(k, v)` for every value.
L518 `copyHeader(rw.Header(), res.Header)` runs on the client's writer before the status is written.
Traefik v3.8.3 `pkg/proxy/httputil/proxy.go` L55 builds this `httputil.ReverseProxy`.
