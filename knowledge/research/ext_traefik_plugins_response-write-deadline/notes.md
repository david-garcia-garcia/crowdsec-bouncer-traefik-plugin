# Traefik plugin response write deadline

Whether a Yaegi plugin inside Traefik can bound its own response writes with `http.NewResponseController(w).SetWriteDeadline`, per protocol, and how that deadline combines with the `writeTimeout` settings of Traefik.

Fetched and measured: 2026-12-25. Pins: `traefik/traefik@v3.8.3`, Go 1.25.6 `src/net/http`. The writer chain a plugin receives is in `../ext_traefik_plugins_body-read-deadline/`.

## One deadline per connection or stream, the last call wins

- HTTP/1.1: `response.SetWriteDeadline` sets the deadline of the client connection. `Server.WriteTimeout` sets the same one after the request header is read, only when it is more than 0, so with `WriteTimeout` 0 nothing clears a deadline a handler left: the next request on a kept-alive connection inherits it. (`src/net/http/server.go` L503-504, L1029-1031)
- HTTP/2: a timer per stream. `Server.WriteTimeout` arms it at the start of the stream, `SetWriteDeadline` replaces it, and the zero time stops it. When it fires, the server resets that stream only. (`src/net/http/h2_bundle.go` L5959-5961, L6171-6172, L6809-6824)
- `net/http` buffers a small response and sends it after the handler returns. A handler that clears its deadline without a flush leaves that send unbounded. Measured on v3.8.3 over HTTP/2 with a flow-control window of 0: 1,000 ban pages of 1.3 KB with a 3 s deadline and no flush keep 1,000 goroutines; with the flush inside the deadline, none.

- HTTP/1.1: the first bytes of a response wait until `net/http` has read the rest of a request body of up to 256 KiB. The write deadline does not end that read; `Server.ReadTimeout` does. When the read ends after the write deadline, the response is lost. Measured with a Go server (1 s write deadline): body sent after 2 s, no response at 2 s; body never sent and `ReadTimeout` 3 s, closed at 3 s; body never sent and no `ReadTimeout`, still held at 6 s.

## Traefik writeTimeout settings

- Entrypoint `transport.respondingTimeouts.writeTimeout` is `http.Server.WriteTimeout`, 0 by default. A plugin reads it from the request context: `http.ServerContextKey` holds the `*http.Server`. (`pkg/server/server_entrypoint_tcp.go` L796-797)
- Router `respondingTimeouts.writeTimeout` (absent in v3.7.17, whose file provider rejects the key; present in v3.8.3) wraps the middlewares of the router. It clears the connection deadline, sets the same instant as the deadline of the request context, and arms the write deadline once, on the first `WriteHeader`, `Write` or `Flush`. A deadline a middleware sets before `WriteHeader` is therefore replaced by the router one; a deadline set after it replaces the router one. (`pkg/middlewares/respondingtimeout/responding_timeout.go`, `serveWithWriteTimeout`, `armWriteDeadline`)
- So a plugin can read both limits before it sets its own: the context deadline for the router, `WriteTimeout` of the server for the entrypoint. A router `writeTimeout: 0` (no limit) leaves no trace in the context.
- `Flush` reaches the client through the wrappers of the `errors` and `retry` middlewares only for a response they do not replace. `compress` in front of the plugin compresses a response shorter than its minimum size when it is flushed. (`pkg/middlewares/customerrors/custom_errors.go` L297-312; `pkg/middlewares/retry/retry.go` L369-381; `pkg/middlewares/compress/compression_handler.go` L314-348)

## Measured per Traefik version

A relayed page of 288 KB, a 3 s deadline set by the plugin, a client that does not read and leaves after about 15.5 s.

| Traefik | Protocol | Client | Request ends after |
| --- | --- | --- | --- |
| v3.7.11 | HTTP/1.1 | does not read | 15.5 s (not cut) |
| v3.7.11 | HTTP/2 | flow-control window 0 | 15.5 s (not cut) |
| v3.7.16 | HTTP/1.1 | does not read | 15.5 s (not cut) |
| v3.7.17 | HTTP/1.1 | does not read | 3.0 s |
| v3.8.3 | HTTP/1.1 | does not read | 3 s |
| v3.8.3 | HTTP/2 | flow-control window 0 | 3 s |
| v3.8.3 | HTTP/2 | large window, TCP connection never read | 15.5 s (not cut) |

With no plugin on the route and `writeTimeout: 3s` on the entrypoint, v3.8.3 ends the request after 3 s over HTTP/1.1 and over HTTP/2 with a window of 0, and after 15.5 s in the last case.

Traefik ignores command-line options when `--configFile` is given: set the entrypoint `writeTimeout` in the file, or the measurement runs without it.

The last row of the table is a limit of the HTTP/2 server, not of the plugin: the stream reset itself waits for the blocked connection. Traefik's entrypoint `writeTimeout: 3s` does not cut it either (same client, a route without the plugin). HTTP/3 is not measured.

## Sources

- Source: `traefik/traefik@v3.8.3` files named above, read 2026-12-25; Go 1.25.6 `src/net/http/server.go`, `h2_bundle.go`
- Measurements: local containers, Traefik images v3.7.11, v3.7.16, v3.7.17, v3.8.3 (authority: local probe)
