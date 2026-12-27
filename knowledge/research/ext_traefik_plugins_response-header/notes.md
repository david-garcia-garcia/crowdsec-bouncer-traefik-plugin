# Response header a plugin sets before next

What happens to a response header that a Yaegi middleware sets on the `ResponseWriter` before it calls `next.ServeHTTP`: what the visitor and Traefik's JSON access log get.

Measured: 2026-12-27, `traefik:v3.8.3`, `experimental.defaultRuntimeVersion: v2`, HTTP/1.1. A local plugin sets the header; the backend is a Go `net/http` server. HTTP/2 and HTTP/3 are not measured.

| Case | Visitor | Access log |
| --- | --- | --- |
| Backend 200, or Traefik's 502 for a refused connection | Header present | `downstream_<Name>` and `origin_<Name>` |
| Plugin answers without `next` | Header present | `downstream_<Name>` only |
| Backend sends the same name | Both values, the plugin's first | One field, the values joined by `,` |
| Two middlewares set the same name with `Set` | The inner value | The inner value |
| WebSocket upgrade (101) | Header present | `downstream_<Name>` |
| Backend sends 103, then 200 | On the 103 only | Absent |
| `headers` middleware in front, `customResponseHeaders: {<name>: ""}` | Removed on 200, 403 and 502; kept on 101 and 103 | Removed on 200, 403 and 502 |

- The proxy adds backend headers to the ones already set: `copyHeader` uses `Add`. (`.sources/reverseproxy.go.md`)
- After a 1xx answer the proxy clears the whole response header map, so a header set before `next` does not reach the final response. (`.sources/reverseproxy.go.md`)
- A `headers` middleware cannot hide a header from the visitor and keep it in the access log. (measured above)
