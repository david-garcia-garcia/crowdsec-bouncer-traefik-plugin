# net/http full duplex request bodies

What the Go HTTP/1 server does with an unread request body when the handler starts its response, how `ResponseController.EnableFullDuplex` turns that off, and whether a Yaegi plugin inside Traefik v3.7.19 can call it.

Fetched: 2026-12-21. Pin: Go 1.25.6 source (local GOROOT); Traefik v3.7.19 release binary (built go1.27.4) for the measured rows. Permalinks: `https://github.com/golang/go/blob/go1.25.6/src/net/http/<file>`.

## HTTP/1 server default

- When the response header is first written, and the handler has not enabled full duplex, the server deals with any unread request body: a server body with 256 KiB or more unread is left alone but the connection closes after the reply (`tooBig`); a smaller unread rest, a body of unknown length (chunked), or a body reader the handler installed is read and discarded up to 256 KiB + 1 (`discard`). (`server.go` L1414-1480, L564-570; `.sources/server.go.md`)
- So a proxy handler that is still forwarding the body when the backend's response header arrives loses part of the body. The discarded bytes never reach the backend. (authority: inference from the code above; measured in `.sources/local-full-duplex-probe-2026-12-21.md`)
- The default exists for clients that send the whole request before reading the response (Issue 15527). (`server.go` L1414-1427)

## EnableFullDuplex

- `ResponseController.EnableFullDuplex` walks `Unwrap()` to a writer with `EnableFullDuplex() error`, else returns an error matching `ErrNotSupported`. On HTTP/1 it sets `fullDuplex`, which skips the unread-body handling above. (`responsecontroller.go` L119-141, `server.go` L465-467, L507-510; `.sources/responsecontroller.go.md`)
- HTTP/2 always permits concurrent reads and writes; the bundled HTTP/2 writer's `EnableFullDuplex` is a no-op that returns nil. (`h2_bundle.go` L6830-6833; `.sources/h2_bundle.go.md`)
- The flag is per response writer: a backend's own Go server applies the same default to the body the proxy sends it. An echo backend that does not enable full duplex drops 256 KiB + 1 of a chunked body by itself. (authority: measurement, `.sources/local-full-duplex-probe-2026-12-21.md`)

## Inside Traefik v3.7.19 (measured)

- A plugin's `http.NewResponseController(rw).EnableFullDuplex()` returned nil through `*plugins.entryWriter` on HTTP/1.1 and HTTP/2 (h2c), and stopped the truncation of an over-limit body after a truncated AppSec read, for a Go and a Python streaming echo backend. (authority: measurement, `.sources/local-full-duplex-probe-2026-12-21.md`; writer chain in `../ext_traefik_plugins_body-read-deadline/notes.md` § Writer the plugin receives)
- Without full duplex, behind Traefik (which clones the request before the plugin, so the server still sees its own `*body`), the loss shows when the unread rest is under 256 KiB at response time (body just over the limit with `Content-Length`) and at every over-limit size for chunked bodies. A `Content-Length` body far over the limit took the `tooBig` path and arrived whole. (authority: measurement)
- Traefik itself, with no plugin on the router, truncated or reset HTTP/1.1 chunked uploads to a streaming echo backend; `Content-Length` and h2c uploads were whole. (authority: measurement)
- HTTP/3 (quic-go writer): not measured.

## Yaegi

- The yaegi v0.16.1 and v0.16.3 stdlib symbols export `http.NewResponseController` and the `ResponseController` type (`stdlib/go1_22_net_http.go` L78, L197 in the local module cache); methods are reached by reflection. A local yaegi v0.16.1 binary ran `EnableFullDuplex` and got nil. Traefik v3.7.19 embeds yaegi v0.16.3 (`../ext_traefik_plugins_body-read-deadline/notes.md` § Version history). (authority: measurement)

- Under yaegi v0.16.1, a comma-ok assertion of `http.NoBody` to an interpreted pointer type (`r.Body.(*bufferedBody)`) does not report false: it panics with `reflect: Field index out of bounds`, raised at the assertion itself even when no field of the result is read. A nil body, a compiled `io.NopCloser` body, and a compiled zero-size struct of another type assert false. A type switch with an interpreted pointer case misses a real value of that type. Checking `r.Body != nil && r.Body != http.NoBody` before the comma-ok assertion answers correctly for every body above. (authority: measurement, a throwaway local yaegi v0.16.1 program, 2026-12-21; guarded by `pkg/wafhop/zzz_yaegi_replay_unread_client_body_test.go`)

## Sources

- Source: `golang/go@go1.25.6:src/net/http/server.go`, `responsecontroller.go`, `h2_bundle.go`
- Source: `github.com/traefik/yaegi@v0.16.1` and `@v0.16.3:stdlib/go1_22_net_http.go`
- Measurement: `.sources/local-full-duplex-probe-2026-12-21.md`
- Extracts: `.sources/`
