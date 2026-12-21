# Devdocs impact
change: forward-whole-body-after-truncated-appsec-read

## Units
- WAF-leg shared request body (unread client body, full duplex before `next`) — subsystem — `pkg/wafhop/body.go`, spec `core_plugin_wafhop_shared-request`
- AppSec client body limit — subsystem — `pkg/appsec/query.go`, spec `core_plugin_appsec_client`
- Bouncer request path order — subsystem — `pkg/bouncer/bouncer.go`, `pkg/bouncer/bouncer_serve_waf.go`
- Real Traefik e2e suite (streaming echo, AppSec full-duplex router) — pattern — `tests/e2e/real/`

## Findings
- [x] language-gap  Unread client body — `core_plugin_wafhop_shared-request` has the usage (predicate, bouncer call, Yaegi gotcha) from implement, no Language term for the state the exported predicate names
- [x] stale-usage  AppSec client — `core_plugin_appsec` says the bytes past `appsecBodyLimit` reach origin, without the full-duplex condition or a pointer to the packet that owns it
- [x] stale-usage  Bouncer request path — `core_plugin_middleware` ServeHTTP order line ends `ModSec, next`, missing `enableFullDuplexForUnreadClientBody`
- [x] stale-usage  WAF-leg shared request — `index_core_plugin` description of `core_plugin_wafhop_shared-request` does not mention the full-duplex rule
- Real Traefik e2e suite — `build_e2e_real` already updated in implement (domain `modsec` file list, `stream-echo` service, case description, key files): none.

## Operator docs
- `docs/configuration.md` `appsecBodyLimit`: the bytes past the limit reach the application also when it answers before reading the whole body; scoped to HTTP/1.1 and HTTP/2 (HTTP/3 not measured).
- `docs/how-it-works.md` The request body: same sentence, same scope.
- Unchanged: `README.md` warning (states only the 10 MB AppSec cap), `docs/how-to/streaming-request-bodies.md` (about read deadlines and bypass rules; its row already says the rest reaches the application uninspected), `docs/modsecurity.md`, `docs/failure-modes.md` (no new failure mode: the fallback is a debug line and the request continues).
