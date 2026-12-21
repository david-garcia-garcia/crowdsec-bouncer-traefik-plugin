# Explore

## Concepts

### Units this change would touch

| Unit | Path | Job |
|------|------|-----|
| `bufferBody` / `bufferedBody` | `pkg/wafhop/body.go:104-180` | Replays the buffered bytes, then the unread client body (`complete` false), to whoever reads `req.Body` next. `complete` is unexported. |
| New exported predicate (name set in propose) | `pkg/wafhop/body.go` | Reports that `req.Body` is a replay whose rest is still the unread client body. |
| `Bouncer.ServeHTTP` | `pkg/bouncer/bouncer.go:150-206` | Owns `rw`. Runs LAPI, rate limit, AppSec, ModSec, then calls `b.next.ServeHTTP` at :205. The full-duplex call goes right before it. |
| AppSec read | `pkg/appsec/query.go:261-263` | `wafhop.ReadBody(..., TruncateAtLimit, ctrl, timeout)`: the only read that leaves an incomplete replay. Unchanged. |
| ModSec read | `pkg/modsecurity/inspect.go:46-47` | `RejectOverLimit`: after an AppSec truncation it either reads the rest whole (replay becomes complete) or answers 413. Unchanged. |
| Unit test (new) | root `zzz_*_test.go` (through `New` + `ServeHTTP`) or `pkg/wafhop` | HTTP/1.1 front -> bouncer -> `httputil.ReverseProxy` -> streaming echo; owner decision 2. |
| Real e2e (new) | `tests/e2e/real/` (compose service, dynamic router, Pester case) | Streaming echo behind Traefik v3.7.19 with a body over `appsecBodyLimit`; owner decision 3. |

### How they connect

```
client ──HTTP/1.1──> Traefik net/http server (response.fullDuplex=false by default)
                       │  request cloned by Traefik middlewares; server keeps its own *body
                       ▼
                     plugin ServeHTTP(rw = *plugins.entryWriter)
                       ├─ AppSec  ReadBody(limit, TruncateAtLimit) ─> req.Body = replay{buf, rest=client body, complete=false}
                       ├─ ModSec  ReadBody(limit, RejectOverLimit) ─> replay complete=true, or 413 (next not called)
                       ├─ [NEW] replay still incomplete? -> http.NewResponseController(rw).EnableFullDuplex()  (error: debug log)
                       ▼
                     next (Traefik proxy) streams req.Body to the backend
                       ▼
backend answers while it reads ─> Traefik writes response header ─> net/http server, not full duplex:
   unread rest < 256 KiB or chunked  -> discards up to 256 KiB+1 of the client body (backend gets a truncated body)
   unread rest >= 256 KiB (with CL)  -> leaves it, closes the connection after the reply (body arrives whole)
```

### Call sites that matter

- `b.next.ServeHTTP`: 3 sites, roots `pkg/` and `plugin.go`, non-test files (`pkg/bouncer/bouncer.go:158` disabled bouncer, `:175` trusted client, `:205` after the legs). Only `:205` can follow a leg read.
- `wafhop.ReadBody`: 2 non-test callers (`pkg/appsec/query.go:263` TruncateAtLimit, `pkg/modsecurity/inspect.go:47` RejectOverLimit), roots `pkg/`.
- `EnableFullDuplex` in `pkg/`: 0.

### Reproduce

Reproduced. Throwaway probes, not committed; raw output and the extract in `knowledge/research/std_go_net-http_full-duplex/.sources/local-full-duplex-probe-2026-12-21.md`.

1. `go test` probe (Go 1.25.6) with the current `ReadBody(req, 1 MiB, TruncateAtLimit, ctrl, 10s)` signature, a Traefik-like `req.WithContext` clone, `httputil.ReverseProxy`, and a streaming echo backend that itself enables full duplex: AppSec read alone truncated 10/10 at 1 MiB + 100 KiB (HTTP/1.1 Content-Length) and 10/10 at both over-limit sizes (chunked). With `EnableFullDuplex` before the proxy: 0 failures on HTTP/1.1, chunked and HTTP/2. AppSec then ModSec (4 MiB) left the replay complete and needed no full duplex: 0 failures.
2. Real Traefik v3.7.19 Windows binary (built go1.27.4, yaegi v0.16.3) with the plugin as a local plugin, patched to call `EnableFullDuplex` before next when the replay is incomplete and header `X-Probe-Fd: 1` is set: without the header, 5/5 truncated at 1 MiB + 100 KiB (HTTP/1.1) and at both over-limit sizes (chunked); with it, 0 failures; h2c 0 failures either way. `EnableFullDuplex` returned nil through `*plugins.entryWriter` on HTTP/1.1 (20 calls) and HTTP/2 (10 calls), and the incomplete branch fired only for sizes over the limit.
3. Same Traefik with a Python streaming echo backend (python:3.12-alpine): 4/5 truncated at 1 MiB + 100 KiB HTTP/1.1 and 5/5 chunked over the limit without the call; 0 with it.

Measured differences from the spec table: behind a request clone (as in Traefik), a `Content-Length` body far over the limit (3 MiB with a 1 MiB limit) arrived whole without the fix (0/10, 0/5), because 256 KiB or more was still unread when the response started. The spec table's 10/10 at 3 MiB came from a probe without the clone. The 512 KiB "no plugin" failures are the front server's own behaviour (no plugin read), not the plugin.

### Outside facts used

- Created `knowledge/research/std_go_net-http_full-duplex/` (net/http unread-body handling, `EnableFullDuplex`, Traefik v3.7.19 and yaegi measurements).
- Reused `knowledge/research/ext_traefik_plugins_body-read-deadline/` (writer chain: `entryWriter` exposes `Unwrap`; yaegi v0.16.3 in Traefik v3.7.19).
- Upstream fix read from https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/467 (issue https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/466): it enables full duplex before next whenever AppSec ran with a positive limit, and serves only the buffer under the limit.
- Devdocs consumed: `knowledge/devdocs/core_plugin_wafhop_shared-request.md` (the bouncer is the only owner of `rw`; `ctrl` built per leg call).

## Decisions

- Seam: call `http.NewResponseController(rw).EnableFullDuplex()` in `Bouncer.ServeHTTP` right before `b.next.ServeHTTP` at `pkg/bouncer/bouncer.go:205`, only when the request body is still an incomplete wafhop replay after both legs; an error is a debug log line.
- Seam: `pkg/wafhop` exports a read-only predicate over `*http.Request` for "replay incomplete"; it keeps `complete` private and never sees `rw`.
- Test: the permanent unit test uses a streaming echo backend that enables full duplex itself, sizes limit/2, limit, limit + 100 KiB, 3x limit, plus a chunked case; it asserts every byte echoed and does not assert a no-plugin baseline.
- E2e: a small Python streaming echo service on the existing `python:3.12-alpine` image (same pattern as `dummy-captcha.py`), a router with AppSec and a small `appsecBodyLimit`, and a Pester case with a body of limit + 100 KiB (Content-Length) and a chunked case.
- Rejected: calling `EnableFullDuplex` inside the AppSec leg. ModSec may read the rest afterwards, and the leg does not own `rw`.
- Rejected: upstream #467's unconditional call whenever AppSec ran. Owner decision 1 limits it to an incomplete replay, and under or at the limit the fork already serves only from its buffer.
- Rejected: `pkg/wafhop` calling `EnableFullDuplex` through `ctrl`. It would give the body package a response-side job that belongs to the owner of `rw`.
- Rejected: `jmalloc/echo-server:v0.3.7` (`echo-ws`) as the e2e backend. It reads the whole body before it answers (first byte at 3.30 s after a 3 s pause in the body), so it never triggers the loss.
- Rejected: `traefik/whoami` as the e2e backend. It answers early but drops part of a chunked body itself (1835741 of 2097152+ bytes downloaded directly, no Traefik).
- Live contract: `openspec/specs/core_plugin_wafhop_shared-request/spec.md` (Requirement "ReadBody buffers under the leg's limit and restores the body": `next` reads every client byte) and `openspec/specs/core_plugin_appsec_client/spec.md:230` ("A body longer than the limit SHALL still be forwarded to origin whole"). The code breaks both end to end today; propose may add a scenario for a backend that answers while it reads.

## Open questions

- Q: What does `EnableFullDuplex` do on HTTP/3 (quic-go writer) behind Traefik v3.7.19?
  Rank: additive asked — one new call in `ServeHTTP`, no existing caller changes; owner decision 1 ("On error: debug log only")
  Decision: assumed — not measured. If the quic-go writer has no `EnableFullDuplex`, the controller returns `ErrNotSupported` and the bouncer logs it at debug and still calls next. HTTP/3 streams have no HTTP/1 drain-before-write rule, so there is nothing to turn off there. Owner acknowledged at pullrequest: covered by owner decision 1 ("On error: debug log only"); HTTP/3 stays unmeasured.
  By: explore

- Q: Where does the full-duplex call go when AppSec and ModSec both run?
  Rank: additive asked — new call before an existing next site; owner decision 1 ("Before calling next")
  Decision: resolved — right before `b.next.ServeHTTP` at `pkg/bouncer/bouncer.go:205`, keyed on the replay state after both legs. Measured: AppSec truncation then a ModSec read that takes the rest leaves a complete replay (0 failures without full duplex); a ModSec over its limit answers 413 and next is not called. The bouncer is the only owner of `rw`.
  By: explore

- Q: How does `pkg/wafhop` expose "replay not complete"?
  Rank: additive asked — new exported function in a package this change extends; owner decision 1 ("expose 'complete' from wafhop as needed")
  Decision: assumed — `wafhop.ReplayHasUnreadClientBody(httpReq *http.Request) bool`, true only when `req.Body` is a wafhop replay whose rest is the unread client body. `bufferedBody.complete` stays unexported. The bouncer helper `enableFullDuplexForUnreadClientBody` (`pkg/bouncer/bouncer_serve_waf.go`) calls it right before `next`.
  By: propose

- Q: Does `EnableFullDuplex` reach the connection through Traefik v3.7.19's ResponseWriter wrappers?
  Rank: additive asked — no structure changes; owner decision 3 names this as unverified
  Decision: resolved — measured on the Traefik v3.7.19 release binary: nil through `*plugins.entryWriter` on HTTP/1.1 and HTTP/2, and the over-limit truncation disappears. The real e2e still proves it on Linux in CI.
  By: explore

- Q: Does yaegi expose `(*http.ResponseController).EnableFullDuplex`?
  Rank: additive asked — no structure changes; owner decision 1 (the call runs under yaegi)
  Decision: resolved — Traefik v3.7.19 embeds yaegi v0.16.3 (not v0.16.1). The measured Traefik run above executed the call under it. The local yaegi v0.16.1 binary (the one `pkg/yaegitest` uses) also returned nil. Both versions export the `ResponseController` type and `NewResponseController` in `stdlib/go1_22_net_http.go`.
  By: explore

- Q: Does HTTP/2 truncate, and what does `EnableFullDuplex` return there?
  Rank: additive asked — no structure changes; owner decision 1
  Decision: resolved — no truncation on HTTP/2 with or without the call (Go 1.25.6 TLS h2: 0/40 each; Traefik h2c: 0/20 each). The call returns nil (the bundled HTTP/2 writer's method is a no-op).
  By: explore

- Q: Which backend does the real e2e use, given that `jmalloc/echo-server` may not answer while it reads?
  Rank: additive asked — new compose service and router, no existing service changes; owner decision 3 ("an echo backend behind Traefik")
  Decision: resolved — owner accepted: a new Python streaming echo service on `python:3.12-alpine` (already in the stack for `dummy-captcha`), mounted script, Traefik disabled on its labels like the other helpers. Measured: it answers at once and echoes every byte; behind Traefik it shows the loss without the call and none with it. `echo-ws` (jmalloc) reads the whole body first; `traefik/whoami` drops chunked bytes itself.
  By: propose

- Q: How does the e2e send a body over `appsecBodyLimit` without a 10 MiB upload, and which size proves the fix?
  Rank: additive asked — new router config; owner decision 3 ("a body larger than `appsecBodyLimit`")
  Decision: resolved — owner accepted: a dedicated router `appsec-full-duplex` with `appsecBodyLimit` 1 MiB and a body of limit + 100 KiB with `Content-Length`, plus the same size chunked, each echoed byte-exact. A `Content-Length` body far over the limit arrives whole without the fix behind Traefik, so it cannot be the proving case.
  By: propose

- Q: Real Pester stack or the mock (binary Traefik) suite for the e2e case?
  Rank: additive asked — new test case only; owner decision 3 ("Real e2e case")
  Decision: resolved — owner accepted: the real Pester stack (`tests/e2e/real/`), as the owner wrote. The mock suite also runs a real Traefik v3.7.19 binary but only on Linux/macOS (`ensure_traefik`), and its built-in backend does not echo.
  By: propose

- Q: What shape keeps the permanent unit test deterministic?
  Rank: additive asked — new test file; owner decision 2
  Decision: resolved — owner accepted: the echo backend enables full duplex itself (without it, a chunked body loses 256 KiB + 1 at the backend's own Go server, measured with and without the plugin); no no-plugin baseline row; drive it through `New` + `ServeHTTP` so it covers the bouncer call, not only wafhop. limit + 100 KiB fails reliably without the fix (10/10, Content-Length and chunked); 3x limit with `Content-Length` passes without the fix when the request is cloned, so it stays a size in the table, not the red case. Owner accepted the shape; root file `zzz_servehttp_appsec_full_duplex_test.go`, Yaegi-safe closures, plus an AppSec + ModSec row and a recorder-writer row for the debug log. Implement: the httptest front hands the plugin its own request (no Traefik-like clone), so without the call all four over-limit rows fail (limit + 100 KiB and 3x limit, `Content-Length` and chunked), 3/3 runs natively and under Yaegi v0.16.1; under/at limit and AppSec + ModSec pass without it (regression guards). Real Traefik keeps limit + 100 KiB as the proving size in the e2e.
  By: implement

- Q: Does this need to be a PR separate from #237?
  Rank: additive asked — no structure changes; owner decision 4
  Decision: resolved — settled. #237 is merged on master (7f6338e5) and this is its own PR (#250). No release has been cut since, so both still ship in the same release.
  By: explore

- Q: Should the plugin also enable full duplex when no leg read the body (Traefik alone truncates HTTP/1.1 chunked uploads to a streaming backend, measured)?
  Rank: additive incidental — no unit changes; the requirement lists "paths where no leg read the body" under Out of scope
  Decision: assumed — no. Only the incomplete-replay case gets the call. The Traefik-only behaviour is recorded in the research note.
  By: explore

- Q: Can full duplex deadlock clients that send the whole request before reading the response (net/http Issue 15527)?
  Rank: additive asked — behaviour of the new call; owner decision 1
  Decision: assumed — acceptable. The call runs only when next will stream the rest of the body (the proxy keeps reading it), and HTTP/2 already behaves this way. Upstream #467 enables it more broadly.
  By: explore
