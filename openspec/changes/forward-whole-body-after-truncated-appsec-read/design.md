# Design

## Context

See proposal.md (Why). Current shape:

- `wafhop.bufferBody` (`pkg/wafhop/body.go`) puts a `*bufferedBody` on `req.Body`. When the read hit the limit (`complete` false), the replay is `io.MultiReader(buffer, src)` and `src` is the unread client body. `complete` is unexported. No exported way to ask about it exists.
- AppSec reads with `TruncateAtLimit` (`pkg/appsec/query.go`), the only read that leaves an incomplete replay. ModSec reads with `RejectOverLimit` (`pkg/modsecurity/inspect.go`). After an AppSec truncation, ModSec either reads the rest into a new, complete replay or answers 413, and then `next` is not called.
- `Bouncer.ServeHTTP` (`pkg/bouncer/bouncer.go`) is the only owner of `rw`. It calls `b.next.ServeHTTP` in three places: disabled bouncer, trusted client, and after the legs. Only the last one can follow a leg read.
- Measured (`knowledge/research/std_go_net-http_full-duplex/notes.md`): `EnableFullDuplex` returns nil through Traefik v3.7.19's `*plugins.entryWriter` on HTTP/1.1 and HTTP/2 and runs under Yaegi v0.16.1 and v0.16.3. On HTTP/2 the call is a no-op.

## Goals / Non-Goals

**Goals:**

- One call site, right before `next`, keyed on the body state after both legs.
- The response side stays with the owner of `rw`. The body side stays in `pkg/wafhop`.
- Tests that fail without the call: a unit test through `New` and `ServeHTTP`, and a real Traefik e2e.

**Non-Goals:**

- Full duplex on paths where no leg read the body (disabled bouncer, trusted client, bypassed legs).
- Holding one `ResponseController` for the whole `ServeHTTP` instead of one per leg. Out of scope (see Decisions).
- Measuring HTTP/3.

## Decisions

### Predicate `wafhop.ReplayHasUnreadClientBody(httpReq *http.Request) bool`

True only when `httpReq.Body` is a `*bufferedBody` with `complete` false, which means `next` will stream the unread client body after the buffered bytes. It returns false for any other body (nil, `http.NoBody`, a body no leg wrapped, a complete replay). It lives in `pkg/wafhop/body.go` next to `bufferedBody`, and `complete` stays private. It checks `HasBody` before the type assertion: under Yaegi v0.16.1 the comma-ok assertion of `http.NoBody` to `*bufferedBody` reports ok and the field read panics (found by `make yaegi_test` on a bodyless GET; guarded by a `pkg/wafhop` Yaegi test).

- The name says what the caller acts on: a replay whose rest is still the client's unread body. It does not name the response-side action, so the body package does not take on a response job.
- Rejected: exporting `complete` or the `bufferedBody` type. That would leak the replay's internals to every caller.
- Rejected: `wafhop` calling `EnableFullDuplex` through the per-leg `ctrl`. The leg runs before ModSec, which may still read the rest, and `ctrl` is the bouncer's.

### Bouncer helper `enableFullDuplexForUnreadClientBody(rw, req)`

A `*Bouncer` method in `pkg/bouncer/bouncer_serve_waf.go`, next to the other request-path helpers the WAF legs share. `ServeHTTP` calls it right before the last `b.next.ServeHTTP` (after `serveModSec`). The helper:

1. Returns when `wafhop.ReplayHasUnreadClientBody(req.Request)` is false.
2. Calls `http.NewResponseController(rw).EnableFullDuplex()`.
3. On error, logs `b.log.Debug("ServeHTTP:enableFullDuplex", "ip", req.IPAddrString(), "error", err)` and returns. `ServeHTTP` then calls `next` either way.

- A new `ResponseController` costs one small allocation and only runs on the over-limit path. Reusing the per-leg controllers would mean threading one controller through `serveAppSec` and `serveModSec`, which this change does not need.
- Rejected: upstream #467's call whenever AppSec ran with a positive limit. Under or at the limit, the fork already serves only from its buffer, so full duplex there would add the Issue 15527 risk with no gain.
- Rejected: calling it inside `serveAppSec`. ModSec may read the rest afterwards, and then full duplex is not needed.

### Unit test: root `zzz_servehttp_appsec_full_duplex_test.go`

Same package and Yaegi pattern as `zzz_servehttp_body_read_bound_test.go`. It runs natively and under `make yaegi_test`.

- Shape: `httptest.NewServer` (HTTP/1.1) whose handler is the plugin from `New(...)`, with `next` being an `httputil.ReverseProxy` to a streaming echo origin. The origin enables full duplex itself, writes and flushes its header at once, then copies the body back. Without that, the origin's own Go server drops 256 KiB + 1 of a chunked body, with or without the plugin. AppSec is a draining fake (`drainingWAF`) that records how many bytes it got. `appsecBodyLimit` is 1 MiB.
- Rows (`Content-Length`): limit/2, limit, limit + 100 KiB, 3x limit. Chunked: limit + 100 KiB and 3x limit. AppSec then ModSec (`modsecBodyLimit` 4 MiB) with limit + 100 KiB. Each row checks that the echo is byte-exact and that AppSec got `min(limit, size)` bytes. Repeat each row a few times, enough that limit + 100 KiB fails reliably when the call is removed (the probe failed 10/10). There is no no-plugin baseline row: that shape fails at the front server without the plugin.
- Yaegi: name every closure parameter (`_ http.ResponseWriter`, `_ *http.Request`), and avoid unnamed-parameter closures that capture variables (Yaegi v0.16.1 slot bug noted in the bound test). Close servers through a closure (`t.Cleanup(func() { srv.Close() })`).
- Fallback, debug log on error: a `pkg/bouncer` or root test with `httptest.NewRecorder()` as `rw` (no `EnableFullDuplex`, so the controller returns `ErrNotSupported`). It checks that `next` runs and the debug line is logged, using the existing log-capture helpers (`zzz_logsink_test.go` / `zzz_debug_attrs_test.go` pattern).
- Predicate: `pkg/wafhop` tests for nil body, a body no leg wrapped, a complete replay, a truncated replay, and a truncated AppSec replay followed by a ModSec `RejectOverLimit` read of the rest (false).

### Real e2e: Python streaming echo and an AppSec-only router

- `tests/e2e/real/config/stream-echo.py` on `python:3.12-alpine` (the image already used for `dummy-captcha`), mounted read-only, Traefik labels off like the other helpers. It sends the response header at once, then echoes each request chunk as it reads it. It handles both `Content-Length` and chunked request bodies. Explore measured it behind Traefik: loss without the call, none with it. `jmalloc/echo-server` reads the whole body first, and `traefik/whoami` drops chunked bytes by itself, so neither shows the bug.
- `tests/e2e/real/config/dynamic/appsec-full-duplex.yml`: router `appsec-full-duplex` (`PathPrefix(/appsec-full-duplex)`), AppSec-only middleware with `appsecBodyLimit: "1048576"` and `lapiEnabled: "false"`, on an AppSec listener without CRS so random body bytes are not blocked (as `waf-dual.yml` does), and a file-provider service pointing at the echo container.
- `tests/e2e/real/appsec_full_duplex.Tests.ps1` in the `modsec` domain of `PesterDomains.ps1` (the WAF domain): POST 1 MiB + 100 KiB with `Content-Length`, and the same size chunked (`HttpClient` with `TransferEncodingChunked`, or curl). Both must echo back byte-exact (same length and hash).

## Risks / Trade-offs

- [Full duplex and clients that send the whole request before reading (Issue 15527)] → The call runs only when `next` still streams the body, so the proxy keeps reading it. HTTP/2 already behaves this way, and upstream enables it more widely.
- [HTTP/3 writer without `EnableFullDuplex`] → The controller returns `ErrNotSupported`. The bouncer logs at debug and forwards as today. Not measured (explore row, assumed).
- [Yaegi and an in-test HTTP server, proxy and echo] → Follow the closure rules above. If a Yaegi-only failure shows up that native Go does not have, fix the test shape, not the production code, and record it on the run.
- [Timing-dependent loss in the unit test] → limit + 100 KiB leaves less than 256 KiB unread when the response starts, which is the path that drops bytes. Rows repeat so a missing call fails reliably. The 3x limit `Content-Length` row may pass without the call (`tooBig` path) and stays as coverage, not as the red row.
- [Traefik alone truncates HTTP/1.1 chunked uploads when no leg read the body] → Out of scope and recorded in the research note. The e2e chunked case runs on the AppSec router, where the call fixes it (measured).

## Migration Plan

None. No config or default changes. Rollback is reverting the commit.
