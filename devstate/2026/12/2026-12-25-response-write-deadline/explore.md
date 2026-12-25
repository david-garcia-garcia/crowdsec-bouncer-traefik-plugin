# Explore

## Concepts
- `Bouncer.ServeHTTP` (`pkg/bouncer/bouncer.go`): the only entry. Each step (`handleRemediationServeHTTP`, `serveLAPI`, `serveRateLimit`, `serveAppSec`, `serveModSec`) returns true when it wrote the response; otherwise the request goes to `next`. So one place sees every response the plugin writes.
- Writers under those steps: `handleBanStatusServeHTTP`, `writeNoStoreError`, `handleAppsecResponseServeHTTP`, `captcha.Client.ServeHTTP`, `captcha.Client.WriteSolvedRedirect`, `modsecurity.WriteBlock`, and the 502 in `ServeHTTP`.
- `http.NewResponseController(rw)` call sites that need the original writer: 3 (`bouncer_serve_appsec.go`, `bouncer_serve_modsec.go`, `bouncer_serve_waf.go`). Searched `pkg/` and `plugin.go` without tests. Under Yaegi an `Unwrap` method of an interpreted type is not visible to `net/http`, so the first two must read the original writer from the wrapper; the third only runs before `next` and gets the original writer.
- Reproduce, Traefik v3.8.3 with the plugin under Yaegi: a client that stops reading keeps its request until it leaves. 1,000 stalled requests for a 288 KB AppSec page keep about 930 MiB resident; the same requests read normally keep about 210 MiB. A 1.3 KB ban page is held too, over HTTP/2.
- Outside facts: `knowledge/research/ext_traefik_plugins_response-write-deadline/`.

```
ServeHTTP(rw) -- answer := answerwriter over rw --> steps(answer) -- true --> answer.Finish()  (deadline, flush, clear)
                                                     | false
                                                     +--> next.ServeHTTP(rw)   (original writer, no deadline)
```

## Decisions
- Chosen: a writer in its own package that wraps the client writer for the plugin's steps only. It arms the deadline when the response starts, not when the request arrives, so a slow AppSec, captcha or ModSecurity call does not consume it. `next` receives the original writer.
- Chosen: `Finish` flushes inside the deadline, then clears it. A failed response keeps its deadline: the connection or stream is not reused.
- Chosen: the writer holds up to 4,096 bytes, the most `net/http` holds (2,048 on HTTP/1.1, 4,096 on HTTP/2), so a small response keeps the `Content-Length` that the flush would otherwise replace by chunks.
- Chosen: the deadline is the earliest of the setting, the router `writeTimeout` (context deadline) and the entrypoint `writeTimeout` (server in the context, counted from the start of `ServeHTTP`). It is set after `WriteHeader`, because the router arms its own there.
- Chosen: one log line, in the bouncer. The write sites stop logging client write errors.
- Rejected: a deadline around each write site. Five sites and two packages would each need the flush and the log.
- Rejected: write in a goroutine and return. The server still waits for the blocked response.
- Live contract: `core_plugin_middleware_bouncer` and `core_plugin_middleware_config-validation`.

## Open questions
- Q: What happens to an HTTP/2 client that opens a large window and never reads the TCP connection?
  Rank: additive asked — no contract moves; Desired 2
  Decision: assumed — not cut. The stream reset waits for the same blocked connection, and Traefik's own entrypoint `writeTimeout` does not cut it either (measured). The docs name this limit and recommend a concurrency limit per client.
  By: explore
- Q: How does the deadline combine with Traefik's own `writeTimeout`?
  Rank: additive asked — new code; Desired 5
  Decision: resolved — the shortest wins, for the entrypoint and for the router. One case remains: a router with `writeTimeout: 0` on an entrypoint that has one cannot be told apart, so the plugin's responses still follow the entrypoint limit there.
  By: explore
- Q: What happens to an HTTP/1.1 client that is still sending a small request body when the plugin answers?
  Rank: additive incidental — a side effect of the deadline
  Decision: assumed — `net/http` reads a body of up to 256 KiB before it sends the response, so a client that needs longer than the setting to finish gets no page. The request is released when it was before (body complete, or the entrypoint `readTimeout`). Accepted and documented.
  By: codereview
- Q: Can the setting be turned off?
  Rank: additive asked — new setting; Desired 4
  Decision: resolved — no, like the other timeouts: a Go duration of more than 0.
  By: explore
- Q: Which Traefik versions apply the deadline?
  Rank: additive asked — documentation; Desired 2
  Decision: resolved — v3.7.17 and later. On v3.7.11 and v3.7.16 the write is not cut and the plugin answers as if it had no deadline (measured).
  By: explore
- Q: Does the flush change what a middleware in front of the plugin does?
  Rank: additive incidental — a side effect of the flush
  Decision: assumed — `compress` in front of the plugin also compresses a page shorter than its minimum size. `errors` and `retry` keep replacing the responses they replace. Accepted.
  By: explore
