# Design

## Context

See `proposal.md` (Why). Traefik decodes plugin config with mapstructure onto `CreateConfig()`'s struct: keys match Go field names case-insensitively, no string-to-duration hook, no `ErrorUnused` (`knowledge/research/ext_traefik_plugins_config-decode`, rechecked on v3.7.19). Measured on `traefik:v3.7.19`: an unknown key is dropped without a log line; a `New` error disables the router (404) and Traefik logs the error. The existing duration key `rateLimitSyncRate` uses `RateLimitSyncRateDuration` in `pkg/configuration/configuration.go`.

## Goals / Non-Goals

**Goals:**
- Seven timeout keys as Go durations, validated at startup, each error naming the key.
- LAPI request-path and background calls on separate timeouts, one shared leg.

**Non-Goals:**
- Backoff periods and intervals (`*BackOffPeriodSecs`, `*IntervalSeconds`, `captchaGracePeriodSeconds`, `reclaimGraceSeconds`).
- Transport-level dial, TLS and idle timeouts; Redis timeouts.
- Detecting or reporting removed `*Seconds` keys or any other unknown key (owner decision 2026-12-21: ignored silently, like every unknown key).

## Decisions

- **D1. String fields, one parser.** `Config` gains `AppsecHTTPTimeout`, `ModsecHTTPTimeout`, `LapiHTTPTimeout`, `LapiStreamTimeout`, `CaptchaSiteverifyHTTPTimeout`, `AppsecBodyReadTimeout`, `ModsecBodyReadTimeout` (`string`, json tags `appsecHttpTimeout`, ...). The Go field name is what Traefik matches, so it must spell the key. One unexported parser `positiveDuration(field, raw string) (time.Duration, error)`: trim, `time.ParseDuration`, reject `<= 0`, errors `"<Field>: <reason>"`. `ValidateParams` runs it over a table of the seven fields. Exported accessors (one per key, `(time.Duration, error)`, like `RateLimitSyncRateDuration`) feed the legs; after `ValidateParams` they cannot fail, and a caller that still gets an error returns it. Defaults live in `New()` as strings; `DefaultBodyReadTimeoutSeconds` becomes `DefaultBodyReadTimeout = 30 * time.Second` with the string default `"30s"`. Rejected: `time.Duration` fields (Traefik has no decode hook, `"2s"` would fail to decode); bare numbers as seconds (owner decision: `time.ParseDuration` only).
- **D2. Removed keys.** No detection: `Config` gets no catch-all field and `ValidateParams` does not look for the six removed keys, which Traefik drops silently like any unknown key (owner decision 2026-12-21). Operators migrate with the table in the PR body and release notes.
- **D3. LAPI split.** `transport` holds one `*http.Transport` and two clients: `liveClient` (`Timeout = lapiHttpTimeout`) and `backgroundClient` (`Timeout = lapiStreamTimeout`), plus `httpTimeout` / `streamTimeout` for `fieldsDiffer`. `sendQuery` takes the `*http.Client` (or a selector) to use; `crowdsecQuery` splits into a live and a background variant. Call sites: `queryLiveDecisions` -> live; `fetchAndApplyStreamDecisions`, `getToken`, metrics reporter `query` -> background. The 401 replay in `sendQuery` keeps the client it was given. `closeIdle` closes the shared transport once. `AdoptTransport`'s INFO line logs `httpTimeout` and `streamTimeout` as duration strings. Rejected: per-request `context.WithTimeout` (cancel must wait for the body read on every path); two transports (split pool, double TLS setup).
- **D4. Identities.** `pkg/lapi/identity.go` `ownership` gets `HTTPTimeout time.Duration` and `StreamTimeout time.Duration` (json `httpTimeout`, `streamTimeout`); `pkg/appsec/session.go`, `pkg/modsecurity/session.go` and `pkg/captcha/session.go` store their parsed durations the same way. `SessionHex` stays timeout-free.
- **D5. Consumers.** AppSec and ModSec clients store `time.Duration` (`httpTimeout`, `bodyReadTimeout`); `modsecurity.newHTTPClient` takes a `time.Duration`; `BodyReadTimeoutSeconds()` becomes `BodyReadTimeout() time.Duration`; `handleBodyReadTimeoutServeHTTP` takes a `time.Duration` and logs attr `timeout` as its string. WARN texts name `appsecBodyReadTimeout` / `modsecBodyReadTimeout`.
- **D6. e2e.** Labels in `docker-compose.test.yml` become `...HttpTimeout=${HTTP_TIMEOUT_SECONDS:-30}s`; dynamic files and rendered configs use `2s`, `10s`, `20s`, `60s` where they used the integers.

## Risks / Trade-offs

- Configs that never set a timeout get `2s` on AppSec and LAPI lookups -> slower dependencies trip the failure action sooner. Stated in the PR body and release notes.
- A config that still sets a removed `*Seconds` key runs on the new default without a log line (Traefik drops unknown keys). Mitigation: the migration table in the PR body and release notes.
