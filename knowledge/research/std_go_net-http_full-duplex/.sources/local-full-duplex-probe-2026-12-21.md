---
title: Local probes, full duplex after a truncated AppSec read (Go 1.25.6, Traefik v3.7.19 windows/amd64)
fetched: 2026-12-21
authority: measurement
ref: throwaway probes, not committed (ticket 2026-12-21-appsec-full-duplex-over-limit)
---

Setup A (go test, Go 1.25.6): httptest front -> `req.WithContext` clone -> `wafhop.ReadBody(req, 1 MiB, TruncateAtLimit, ctrl, 10s)` [-> optional ModSec read 4 MiB RejectOverLimit] [-> optional `ctrl.EnableFullDuplex()`] -> `httputil.ReverseProxy` -> echo backend `io.Copy(rw, req.Body)`. 10 requests per cell. Sizes 512 KiB, 1 MiB, 1 MiB+100 KiB, 3 MiB.

Backend WITHOUT EnableFullDuplex, chunked request: every scenario (also no plugin, also front with full duplex) loses exactly 262145 bytes (256 KiB + 1) at the backend's own net/http server (discard path, unknown length).

Backend WITH EnableFullDuplex:
| front | h1 Content-Length | h1 chunked | h2 (TLS) |
| no plugin | 3/10, 1/10, 1/10, 0/10 truncated | 10/10 truncated at every size | 0 |
| AppSec read | 0, 0, 10/10, 0 | 0, 0, 10/10, 10/10 | 0 |
| AppSec read + EnableFullDuplex | 0 | 0 | 0 (EnableFullDuplex returned nil) |
| AppSec read then ModSec read 4 MiB (replay complete) | 0 | 0 | 0 |

Setup B (Traefik v3.7.19 binary, built go1.27.4, windows/amd64; plugin as local plugin with a probe patch: before next, when the replay is incomplete, call `http.NewResponseController(rw).EnableFullDuplex()` if request header `X-Probe-Fd: 1`, log the result and `%T` of rw). AppSec stand-in answers 200; `appsecBodyLimit: 1048576`. 5 requests per cell.

Backend Go streaming echo with EnableFullDuplex:
| | h1 CL | h1 chunked | h2c |
| no fd | 0, 0, 5/5, 0 | 0, 0, 5/5, 5/5 | 0 |
| fd | 0 | 0 | 0 |
Log: `err=<nil> rw=*plugins.entryWriter` for HTTP/1.1 (20) and HTTP/2.0 (10). The incomplete-replay branch fired only for the two sizes over the limit.

Backend python:3.12-alpine streaming echo (headers sent at once, each chunk echoed as read): no fd 4/5 truncated at 1 MiB+100 KiB h1 CL; 5/5 at both over-limit sizes h1 chunked; fd 0 everywhere; h2c 0 everywhere.

Traefik router without the plugin, same Go backend: h1 CL 0; h1 chunked 5/5 truncated or reset at every size; h2c 0.

Backends answering while reading (curl, 1 MiB, 3 s pause, 1 MiB, HTTP/1.1 chunked): `jmalloc/echo-server:v0.3.7` first byte at 3.30 s (reads the whole body first), echoed 2097260 bytes; `traefik/whoami` first byte at 0.05 s, 1835741 bytes downloaded (drops part of a chunked body itself). Python streaming echo: first byte 0.02 s, 2097152 bytes.

Yaegi: local yaegi v0.16.1 binary (go1.25.6): `http.NewResponseController(rw).EnableFullDuplex()` in an httptest handler returned nil and the echo was whole.
