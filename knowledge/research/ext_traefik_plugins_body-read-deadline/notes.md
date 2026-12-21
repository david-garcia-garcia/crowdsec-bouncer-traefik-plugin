# Traefik plugin request body read deadline

Whether a Yaegi plugin running inside Traefik can cut an in-flight request body read with `http.NewResponseController(w).SetReadDeadline`, per protocol, and what Traefik itself already does with read deadlines. Go-side behaviour (which error the read returns, HTTP/1 vs HTTP/2 mechanics) lives in `../std_go_net-http_body-read-deadline/`.

Fetched: 2026-11-23. Pin: `traefik/traefik@v3.7.19`, read from the local module cache `github.com/traefik/traefik/v3@v3.7.19`. Permalinks: `https://github.com/traefik/traefik/blob/v3.7.19/<path>`.

## Writer the plugin receives

- Traefik wraps every Yaegi and Wasm plugin with `wrapExternal`: the plugin's `ServeHTTP` gets an `entryWriter` around the writer that reached the plugin. `entryWriter` has no `SetReadDeadline` of its own and exposes `Unwrap()` to the inner writer. (`pkg/plugins/external.go` L31-46, L60-93; `pkg/plugins/middlewareyaegi.go` L62-65; `.sources/external.go.md`)
- The `next` handler gets an `exitWriter` only when the plugin passes on a different writer. Its `SetReadDeadline` tries the plugin's writer and falls back to the entry writer on `http.ErrNotSupported`; `Unwrap()` returns the plugin's writer. (`pkg/plugins/external.go` L48-57, L96-146)
- In v3.7.19 every ResponseWriter wrapper under `pkg/middlewares` (capture, compress, customerrors x2, observability/status_code, recovery, response_modifier, retry, ingressnginx/snippet) and both plugin writers implement `Unwrap() http.ResponseWriter`. The only `pkg/` writer holders without it (`proxy/fast` writeFlusher, loadbalancer mirror) sit after the middlewares. (`.sources/responsewriter-unwrap.md`)
- So `ResponseController.SetReadDeadline` from the plugin can walk `Unwrap` down to the `net/http` server writer (HTTP/1 `*response`, HTTP/2 stream writer). (authority: inference — from the files above plus `../std_go_net-http_body-read-deadline/` § ResponseController and wrappers; the HTTP/1.1 cut it implies is measured below)

## HTTP/1.1 connection

- At accept, Traefik sets the raw connection read deadline to `now + respondingTimeouts.readTimeout`, "because when we're peeking the first byte to determine whether we are doing TLS, the deadlines at the server level are not taken into account". The `http.Server` also gets `ReadTimeout`. Default `readTimeout` is 60 s. (`pkg/server/server_entrypoint_tcp.go` L287-310, L787-791; `pkg/config/static/static_config.go` L51; `.sources/server_entrypoint_tcp.go.md`)
- The connection handed on is `trackedConnection`, which embeds `tcp.WriteCloser` (`net.Conn` + `CloseWrite`) over the `*net.TCPConn` or a `writeCloserWrapper` over a proxy-protocol conn; only `Close` is overridden, so `SetReadDeadline` reaches the TCP conn. (`server_entrypoint_tcp.go` L409-436, L823-840; `pkg/tcp/handler.go` L22)
- HTTP/1 `SetReadDeadline` writes the same conn deadline as `ReadTimeout`; the last call wins, so a plugin deadline replaces Traefik's readTimeout deadline for that request. A plugin should pass the earlier of the two. (authority: inference — `../std_go_net-http_body-read-deadline/` § ReadTimeout interaction)

## HTTP/2 cleartext (h2c)

h2c is enabled with `http.Protocols.SetUnencryptedHTTP2(withH2c)` on the `http.Server`, not an h2c handler wrapper. (`server_entrypoint_tcp.go` L677-682, L788) So h2c streams are served by `net/http`'s own HTTP/2 server and the HTTP/2 rows of the Go note apply. (authority: inference)

## HTTP/3

For HTTP/3 Traefik itself calls `http.NewResponseController(rw).SetReadDeadline(now + readTimeout)` when `req.ContentLength != 0`. Its comment: quic-go never leaves `req.Body` nil or `http.NoBody`, and `ContentLength` is -1 when the length is unknown. (`pkg/server/server_entrypoint_tcp_http3.go` L68-71, L119-133; `.sources/server_entrypoint_tcp_http3.go.md`) So the quic-go writer supports `SetReadDeadline`, and a plugin deadline through the same controller should work on HTTP/3. (authority: inference — not measured)

## Version history

Owner: `CHANGELOG.md` at v3.7.19. Extract: `.sources/CHANGELOG.md.md`.

- v3.7.12: "Apply read timeout, idle timeout, and max header bytes for HTTP/3" (#13717). (L255; not in v3.7.13)
- v3.7.17: "Fix broken flush, hijack, and deadlines in wrapped ResponseWriters" (#14082). (L77)
- v3.7.18: "Bump github.com/traefik/yaegi to v0.16.3" (#14231). (L34; not in the v3.7.19 section) `go.mod` at v3.7.19 requires `github.com/traefik/yaegi v0.16.3` (L78).

## HTTP/1.1 cut per Traefik version (measured 2026-12-21)

The mock e2e `appsec` scenario runs the plugin in a real Traefik binary. Route `/stream` sets `appsecBodyReadTimeout: 2s`; curl sends an HTTP/1.1 chunked body that sends one byte, stalls 5 s, then ends. The scenario asserts `X-Remediation: error:body-read-timeout` and a Traefik access-log duration in 1500..3500 ms.

Command, from the repository root (the harness downloads Linux or macOS Traefik binaries only, so on another host it runs in a container):

```sh
docker run --rm -e TRAEFIK_VERSION=<version> -v "<repo>:/src" -w /src golang:1.22-alpine \
  sh -c 'apk add -q bash curl tar && bash tests/e2e/mock/scenarios/appsec/run.sh'
```

| Traefik | yaegi in Traefik `go.mod` | HTTP/1.1 stall: status, header | Answered after | Cut at the deadline |
| --- | --- | --- | --- | --- |
| v3.7.11 | v0.16.1 | 400, `error:body-read-timeout` | 4999 ms | No |
| v3.7.16 | v0.16.1 | 400, `error:body-read-timeout` | 4999 ms | No |
| v3.7.17 | v0.16.1 | 400, `error:body-read-timeout` | 2001 ms | Yes |
| v3.7.19 | v0.16.3 | 400, `error:body-read-timeout` | 2001 ms | Yes |
| v3.8.3 | v0.16.3 (v1 runtime) | 400, `error:body-read-timeout` | 2002 ms | Yes |

- On v3.7.11 and v3.7.16 the block arrives when the client ends its body, so the scenario stops at the HTTP/1.1 timing assertion and the HTTP/2 stall case does not run. On v3.7.17 and v3.8.3 the whole scenario passes, and the HTTP/2 stall is answered after 2001 ms.
- The first version measured to cut is v3.7.17, which carries "Fix broken flush, hijack, and deadlines in wrapped ResponseWriters" (#14082). That this PR is the cause is an inference: its diff is not read.
- The v3.7.19 row comes from a run in `golang:1.22` (Debian, curl 7.88.1). With that curl the HTTP/2 stall header dump stays empty on every version, so the HTTP/2 header assertion fails even though Traefik logs the 400 after 2001 ms. Use the Alpine image (curl 8.14.1), as above.
- Earlier evidence: the superseded PR #204 measured on Traefik v3.7.11 that the HTTP/1.1 read was not cut while HTTP/2 was. (`../std_go_net-http_body-read-deadline/` § Measured on the superseded PR #204 branch)

## Sources

- Source: `traefik/traefik@v3.7.19:pkg/server/server_entrypoint_tcp.go`, `pkg/plugins/external.go`, `pkg/plugins/middlewareyaegi.go`, `pkg/server/server_entrypoint_tcp_http3.go`, `pkg/config/static/static_config.go`, `pkg/tcp/handler.go`, `CHANGELOG.md`, `go.mod`, grep of `Unwrap() http.ResponseWriter` under `pkg/`
- Extracts: `.sources/`
