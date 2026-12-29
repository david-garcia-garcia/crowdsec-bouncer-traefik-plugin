# Move the remaining per-request DEBUG logs to TRACE

IssueKey: 2026-12-26-issue-297-server-read-timeout
Size: small
Action: note

## Why this follow-up
A log line written once per request belongs at TRACE (`logger.Trace`). These calls still use `Debug`, most of them on error paths a client or a failing backend can repeat on every request:

| File | Message |
| --- | --- |
| `pkg/bouncer/bouncer_serve_waf.go` | `client body read failed while buffering the request body` |
| `pkg/bouncer/bouncer_serve_waf.go` | `ServeHTTP:enableFullDuplex` |
| `pkg/bouncer/bouncer_serve_appsec.go` | `applyAppsecServeHTTP` |
| `pkg/bouncer/bouncer_serve_modsec.go` | `serveModSec: request body over modsecBodyLimit` |
| `pkg/bouncer/bouncer_serve_modsec.go` | `serveModSec: no sidecar verdict` |
| `pkg/bouncer/bouncer_serve_ratelimit.go` | `serveRateLimit` |
| `pkg/bouncer/bouncer_serve_ratelimit.go` | `msgRateLimitCaptchaDowngrade` |
| `pkg/bouncer/bouncer_serve_lapi.go` | `serveLAPI:LiveLookup` |
| `pkg/appsec/query.go` | `appsecQuery:drainBody` |
| `pkg/appsec/query.go` | `appsecQuery:responseBodyTooLarge` |
| `pkg/appsec/query.go` | `appsecQuery:parseBody` |
| `pkg/modsecurity/inspect.go` | `modsecInspect:drainBody` |
| `pkg/modsecurity/inspect.go` | `modsecInspect:closeBody` |
| `pkg/captcha/captcha.go` | `captcha:Validate` |
| `pkg/lapi/client_http.go` | `crowdsecQuery:drainBody` (also runs outside requests, for example in stream polls) |

`logger.CappedAtDebug` (`pkg/logger/debug_cap.go`) also caps the Redis library logs at DEBUG, and that library logs per failed dial or command. Decide its level together with `serveRateLimit`.

DEBUG logs for startup, instance lifecycle (sleeping, waking) and background polling are not per request and stay as they are.

## Why it was not taken
The owner limited the issue #297 change to the log line it adds (`entry point readTimeout cut the request body`, at TRACE).

## Risks
At `logLevel: DEBUG`, an outage or a client that keeps sending broken bodies writes one line per request. Moving the lines to TRACE hides the per-request cause from an operator who runs at DEBUG today, so the debounced WARN and ERROR signals must be enough to notice each failure.

## Context
Some specs and docs name DEBUG for these lines and must change with the code: `core_plugin_middleware_bouncer` (`ErrClientBodyRead`), `core_plugin_ratelimit_buckets`, `core_plugin_ratelimit_client`, `docs/failure-modes.md`, `docs/configuration.md` (`logLevel`), and the `core_plugin_appsec` and `core_plugin_ratelimit` devdocs. Search for `DEBUG` in `openspec/specs`, `knowledge/devdocs` and `docs`, and update the tests that assert the DEBUG level: `zzz_full_duplex_test.go` and `zzz_rate_limit_captcha_test.go` in `pkg/bouncer`, plus any other that captures logs at DEBUG.
