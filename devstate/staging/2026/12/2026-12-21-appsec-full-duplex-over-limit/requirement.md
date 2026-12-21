# Requirement
IssueKey: 2026-12-21-appsec-full-duplex-over-limit

Source: owner-approved caller spec (issueHost local), copied in full below. Grounded sections follow the spec.

Upstream origin: PR https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/467 and issue https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/466.

---

# Forward the whole request body to the backend when AppSec read only part of it

## Upstream origin
- Upstream PR: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/467 (commit 722ae719, "forward the whole request body after the AppSec read")
- Upstream issue: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/466
- The delivery card MUST cite both links.

## Problem (reproduced 2026-12-20)
When AppSec truncates the body at `appsecBodyLimit`, `wafhop` replays `io.MultiReader(buffer, originalBody)` to next (`pkg/wafhop/body.go` bufferBody). On HTTP/1.x, once the handler starts writing the response while the request body is unread, net/http drains/closes the original body; a backend that answers while it reads (echo, traefik/whoami, streaming endpoints) receives a silently truncated body.

Reproduction (Go 1.25.6, throwaway test, not committed; net/http HTTP/1.1 server -> real `wafhop.ReadBody(req, 1 MiB, TruncateAtLimit)` -> `httputil.ReverseProxy` -> echo backend; 10 requests per size):
| Scenario | 512 KiB | 1 MiB (= limit) | 1 MiB + 100 KiB | 3 MiB |
| no plugin | 6/10 truncated | 0/10 | 0/10 | 0/10 |
| fork AppSec read | 0/10 | 0/10 | 10/10 truncated | 10/10 truncated |
| fork read + EnableFullDuplex | 0/10 | 0/10 | 0/10 | 0/10 |
The probe source is at C:\Users\DavidGarcíaGarcía\AppData\Local\Temp\claude\s\846894067106\scratchpad\zzz_probe_fullbody_test.go (adapt it into a permanent test).
Under/at the limit the fork already serves only from its buffer (better than upstream before #467). ModSec is not affected (RejectOverLimit answers 413 over its limit).

## Owner decision (2026-12-20)
1. Before calling next, when the AppSec read left part of the body unread (replay not complete), call `http.NewResponseController(rw).EnableFullDuplex()`; expose "complete" from `wafhop` as needed. On error: debug log only.
2. Permanent unit test from the reproduction (HTTP/1.1 proxy + echo backend; sizes limit/2, limit, limit+100 KiB, 3x limit; add a chunked case) asserting the backend echoes every byte.
3. Real e2e case: an echo backend behind Traefik with a body larger than `appsecBodyLimit`, proving it works behind Traefik's ResponseWriter wrappers (EnableFullDuplex needs Unwrap support; this is unverified).
4. Separate PR from #237 but same release (#237 makes `appsecBodyLimit: 0` = 10 MiB, sending today's "no limit" users onto this path).

## Out of scope
Other review items.

---

## Current (code)
Measured on origin/master 7f6338e5 (#237 already merged).

- AppSec body read: `pkg/appsec/query.go:261-263` (`newAppsecBodyRequest`) calls `wafhop.ReadBody(httpReq, c.appsecBodyLimit, wafhop.TruncateAtLimit, ctrl, c.bodyReadTimeout)` and sends only the returned bytes to AppSec.
- Replay put back on the request: `pkg/wafhop/body.go:137-146` (`bufferBody`). `complete` is `len(data) <= limit`; complete serves `bytes.NewReader(data)` only, incomplete serves `io.MultiReader(bytes.NewReader(data), src)` with `src` the original client body.
- `complete` lives on the unexported `bufferedBody` (`pkg/wafhop/body.go:162-168`). Exported way for a caller to ask whether the replay is complete: not found.
- `http.NewResponseController(rw)` is built once per leg call in the bouncer and passed down as `ctrl`: AppSec `pkg/bouncer/bouncer_serve_appsec.go:66`, ModSec `pkg/bouncer/bouncer_serve_modsec.go:32`. It is used today only for `SetReadDeadline` (`pkg/wafhop/body.go:154-157`, `cutBodyRead`).
- `EnableFullDuplex` anywhere in `pkg/`: not found.
- Call to next after the legs: `pkg/bouncer/bouncer.go:205` (`ServeHTTP`, after `serveAppSec` at :199 and `serveModSec` at :202). Trusted clients (`bouncer.go:175`) and a disabled bouncer (`bouncer.go:158`) call next without any leg reading the body.
- ModSec over its limit: `pkg/modsecurity/inspect.go:47` reads with `wafhop.RejectOverLimit`, so a body longer than `modsecBodyLimit` returns `ErrBodyTooLarge` and next is not called with a partial replay.
- Second leg after an AppSec truncation: `pkg/wafhop/body.go:109` reuses a prior buffer only when it is complete and untouched; otherwise the second leg reads again from the replay (`TestReadBody_secondLegAfterTruncation`, `pkg/wafhop/zzz_body_test.go:104`).
- AppSec limit default: `pkg/configuration/configuration.go:66-67` (`DefaultAppsecBodyLimit` 10485760) and `:279-283` (`EffectiveAppsecBodyLimit`: 0 or negative means 10 MiB).
- Existing unit tests of truncation: `pkg/wafhop/zzz_body_test.go:27` (`TestReadBody_truncateKeepsTheRestForNext`) reads the replay directly, with no HTTP server, proxy, or response written while the body is unread.
- Yaegi test harness for wafhop: `pkg/wafhop/zzz_yaegi_body_read_deadline_test.go:14`.
- Throwaway reproduction named by the spec: `C:\Users\DavidGarcíaGarcía\AppData\Local\Temp\claude\s\846894067106\scratchpad\zzz_probe_fullbody_test.go` (outside the tree; not committed).
- Spec contract that next reads every client byte: `openspec/specs/core_plugin_wafhop_shared-request/spec.md:8` (scenario "AppSec truncation keeps the rest for origin", :10-13) and `openspec/specs/core_plugin_appsec_client/spec.md:230` ("A body longer than the limit SHALL still be forwarded to origin whole").
- Devdocs for the shared read: `knowledge/devdocs/core_plugin_wafhop_shared-request.md:20` (`ctrl` is `http.NewResponseController(rw)` built by the bouncer, the only owner of `rw`).
- README note on the AppSec limit: `README.md:160`.
- Real e2e: Traefik image `tests/e2e/real/config/docker-compose.test.yml:5` (`traefik:v3.7.19`). Echo backend `echo-ws` (`jmalloc/echo-server:v0.3.7`, compose :626-634) serves router `dual` with AppSec and ModSec (`tests/e2e/real/config/dynamic/waf-dual.yml:6-10`) and router `modsec-ws` with ModSec only (`dynamic/modsec.yml:36-40`). An AppSec-only router in front of an echo backend: not found. `appsecBodyLimit` set in any e2e config: not found (every e2e AppSec router uses the 10 MiB default).

## Out of scope
- Other upstream review items (spec).
- ModSec over-limit behaviour (spec: answers 413).
- Changing `appsecBodyLimit` defaults or the #237 read bound (`openspec/specs/core_plugin_wafhop_shared-request/spec.md:109`).
- Full duplex for paths where no leg read the body (trusted clients, disabled bouncer, bypassed legs): the ask is the case where the AppSec read left part of the body unread.

## Unknowns
- Whether `EnableFullDuplex` reaches the real connection through Traefik's ResponseWriter wrappers (needs `Unwrap` support at every layer); the spec marks this unverified. Explore/e2e owns it.
- Whether yaegi exposes `(*http.ResponseController).EnableFullDuplex` in its generated stdlib symbols for the Go version Traefik v3.7.19 builds with.
- Behaviour of `EnableFullDuplex` on HTTP/2 and HTTP/3 (net/http documents it for HTTP/1; whether it returns an error that only needs the debug log).
- Where "replay not complete" is decided when AppSec and ModSec both run: ModSec may read further from the AppSec replay, so the decision point (AppSec leg, or just before next at `pkg/bouncer/bouncer.go:205`) is open.
- Whether `jmalloc/echo-server:v0.3.7` answers while still reading the body (the property that triggers the truncation), or whether the e2e needs another echo backend.
- How the e2e sends a body larger than the 10 MiB default (large upload) versus a router with a smaller `appsecBodyLimit`.
- The 512 KiB "no plugin" row (6/10 truncated without the plugin) is outside the plugin; whether the permanent unit test must avoid that baseline flake (backend/proxy shape) is open.

## Tensions
- Spec point 4 says #237 is a separate PR in the same release; on origin/master 7f6338e5 #237 is already merged, so this PR lands on top of it rather than beside it.
- The specs already state that next reads every client byte (`core_plugin_wafhop_shared-request/spec.md:8`, `core_plugin_appsec_client/spec.md:230`); the reproduction shows that does not hold on HTTP/1.x when the backend answers while reading. The code matches the spec in isolation (`pkg/wafhop/zzz_body_test.go:27`) but not end to end.
- Spec point 1 places `EnableFullDuplex` "before calling next"; the only owner of `rw` and of the controller today is the bouncer (`pkg/bouncer/bouncer_serve_appsec.go:66`, devdocs `core_plugin_wafhop_shared-request.md:20`), while "complete" is known only inside `pkg/wafhop`.
