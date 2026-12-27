# Remove the Yaegi v1 select workarounds once Yaegi v2 is stable

IssueKey: 2026-12-27-waf-queue-opt-in
Size: large
Action: note

## Why this follow-up
Yaegi v1 (v0.16) keeps one case list per `select` statement and shares it between goroutines, so a goroutine can act on the channel of another one (`knowledge/research/ext_yaegi_interp_select-cases/notes.md`). Yaegi v2 builds the list on each run (`vm/features.go`, v2.0.2). The code avoids `select`, or turns off what needs it. Without v1 these workarounds have no reason to exist:

| Workaround | Where | Without it |
| --- | --- | --- |
| The WAF queue is opt-in, because it uses `select` | `appsecQueueEnabled`, `modsecQueueEnabled`, `pkg/wafhop/queue.go`, the runtime table in `docs/connections.md` and the warnings in `docs/configuration.md` | Queue on by default. Then decide whether the two settings stay |
| `pollTimer`: `time.AfterFunc` instead of a loop with a ticker and a stop channel | `pkg/lapi/poll_timer.go`, for the stream and metrics loops | A plain `select` loop, if it is simpler |
| The ban on `select` in `pkg/lapi` | `Test_lapiHasNoSelectStatement`, and the matching rules in the `core_plugin_lapi_stream-single-flight` spec and devdoc and the `core_plugin_lapi_usage-metrics` devdoc | Remove the test and the rules |
| Connection pool turns and retry waits without `select` | `traefik-middleware-utilities`: `simpleredis/pool.go`, `simpleredis/commands_exec.go`, `simpleredis/resp.go`, `TestSessionSourceHasNoSelect` | Change it there, release, then update the dependency here |
| Grace and flush timers on `time.AfterFunc` | `traefik-middleware-utilities`: `reclaim/table.go`, `windowcounter/limiter.go` | Same |

## Why it was not taken
Yaegi v2 calls itself experimental in its README (v2.0.2), and Traefik v3.8 runs plugins on v1 by default.

## Start when
- Yaegi v2 has a stable release: its README no longer says experimental.
- This plugin no longer runs on v1: `.traefik.yml` sets `runtimeVersion: v2`, and the oldest supported Traefik has it. A stable v2 is not enough: while an operator can still run the plugin on v1, removing a workaround brings the hangs back.
- CI and both e2e suites run on v2 (`2026-12-21-yaegi-v2-runtime.md`).

## Risks
Removed too early, requests or the LAPI poll hang on v1 with no log line. Some workarounds may also be the better design on their own: `pollTimer` leaves no goroutine behind after a stop, and the `simpleredis` wait was measured faster than its alternatives. Compare each one before replacing it, compiled and on v2.

## Context
v1.10.0-beta.6 on Yaegi v1 hung requests with AppSec and ModSec both enabled; the same load on v2 and compiled into Traefik hung none (PR #302). The other v1 workarounds (`atomic.Value` instead of `atomic.Pointer[T]`, no generics named through a package qualifier, interface and type assertion limits) are not part of this note. To find the `select` ones: `grep -rniE "_select|select (statement|case)" pkg vendor/github.com/david-garcia-garcia knowledge openspec/specs`.
