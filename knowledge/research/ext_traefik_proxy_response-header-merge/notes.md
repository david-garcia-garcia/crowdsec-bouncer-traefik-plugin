# Response header set by a middleware and by the backend

What the client receives when a Yaegi plugin sets a response header before calling `next` and the backend sends the same name. Pin: `traefik/traefik@v3.8.3`, `golang/go@go1.25.6`.

- Both proxies append backend headers to the ones already on the writer; neither replaces. (`.sources/reverseproxy.go.md`, `.sources/connpool.go.md`)
- So the client receives two field lines: the middleware's first, the backend's second.
- Traefik's `headers` middleware with an empty `customResponseHeaders` value removes every line of that name, the plugin's too, whether it is listed before or after the plugin. It cannot keep one of the two.

## Measured 2026-12-22

Probe plugin (`rw.Header().Set("X-RateLimit-Limit", "100")`, then `next`), backend that sends `X-RateLimit-Limit: 5`, HTTP/1.1 client in the same Docker network.

| Traefik | Backend sends the header | Client receives |
| --- | --- | --- |
| v3.7.19 | yes | `X-Ratelimit-Limit: 100`, then `X-Ratelimit-Limit: 5` |
| v3.8.3 | yes | same two lines |
| v3.8.3 with `--experimental.fastproxy` | yes | same two lines |
| all three | no | `X-Ratelimit-Limit: 100` |
| all three, `headers` middleware with `X-RateLimit-Limit: ""` before or after the plugin | yes | no line |

Not measured: HTTP/2 and HTTP/3 clients, and whether the fast proxy (not `httputil`) served the third row. Both proxies append in source.
