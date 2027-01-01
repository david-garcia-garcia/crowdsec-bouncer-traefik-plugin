---
url: https://github.com/golang/go/blob/go1.25.6/src/net/http/httputil/reverseproxy.go
ref: golang/go@go1.25.6:src/net/http/httputil/reverseproxy.go
title: net/http/httputil ReverseProxy - backend header copy and 1xx handling
fetched: 2026-12-27
authority: source
---

L294-300 `copyHeader`: for each value of each source header, `dst.Add(k, v)`.

L475-490 `Got1xxResponse`: copies the 1xx headers onto `rw.Header()`, calls `rw.WriteHeader(code)`, then `clear(h)`. Comment: "Clear headers, it's not automatically done by ResponseWriter.WriteHeader() for 1xx responses".

Read from a local Go 1.25.6 installation. The Go version Traefik v3.8.3 is built with was not checked; the lab result in `../notes.md` matches this code.
