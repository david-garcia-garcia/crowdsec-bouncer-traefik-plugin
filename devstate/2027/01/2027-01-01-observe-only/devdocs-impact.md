# Devdocs impact
change: observe-only-mode

## Units
- Observe mode — subsystem — spec `core_plugin_middleware_observe-only`, `pkg/bouncer/observe_only.go`
- Bouncer (remediation header, leg states) — subsystem — `pkg/bouncer/remediation_header.go`
- Action rules — pattern — `pkg/bouncer/bouncer.go`
- Ban page — pattern — `pkg/bouncer/bouncer_serve_remediation.go`
- Captcha request routing — pattern — `pkg/bouncer/bouncer_serve_captcha.go`
- ModSecurity inspect — subsystem — `pkg/modsecurity/inspect.go`
- AppSec — subsystem — `pkg/bouncer/bouncer_serve_appsec.go`
- Rate limit — subsystem — `pkg/ratelimit/`, `pkg/bouncer/bouncer_serve_ratelimit.go`
- LAPI usage-metrics — subsystem — `pkg/lapi/client_metrics.go`
- Real-stack e2e — subsystem — `tests/e2e/real/`

## Findings
- [x] missing-packet  Observe mode — no packet; Language and How-to sat in `core_plugin_middleware`. Produced `core_plugin_middleware_observe-only`, and the neighbor keeps a pointer.
- [x] stale-usage  Action rules — `core_plugin_middleware_action-rules` snippet returned after a ban rule even when the router observes.
- [x] stale-usage  Ban page — `core_plugin_middleware_ban-page` snippet wrote the header without asking `states.observe`.
- [x] stale-usage  ModSecurity inspect — `core_plugin_modsecurity_inspect` snippet lacked the observed block and the observed 413.
- [x] stale-usage  Rate limit — `core_plugin_ratelimit` passed `policy.QuotaHeaders` to `Charge` without the observe condition, and said an observed captcha form goes to the gate.
- [x] stale-usage  AppSec — `core_plugin_appsec` snippet had the old parameters of `answerAppsecQueryError`.
