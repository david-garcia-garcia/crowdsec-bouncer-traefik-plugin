---
url: https://github.com/traefik/traefik/blob/v3.8.3/pkg/proxy/fast/connpool.go
ref: traefik/traefik@v3.8.3:pkg/proxy/fast/connpool.go
title: Traefik fast proxy response headers
fetched: 2026-12-22
authority: source
---

L218-219 `res.Header.VisitAll` calls `r.RW.Header().Add(string(key), string(value))` for every backend header.
