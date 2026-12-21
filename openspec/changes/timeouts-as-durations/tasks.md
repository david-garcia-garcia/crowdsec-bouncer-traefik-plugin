# Tasks

## 1. Configuration

- [ ] 1.1 `pkg/configuration/configuration.go`: replace the six `*Seconds` timeout fields with the seven string fields of design D1 (alphabetical by json tag), defaults in `New()` (`2s`, `10s`, `2s`, `60s`, `10s`, `30s`, `30s`), `DefaultBodyReadTimeout` as a `time.Duration`; add the `positiveDuration` parser, the validation table in `ValidateParams` (remove the six entries from `requiredInt1`), and one accessor per key. Verify: `go build ./...` fails only at the consumers fixed in 2-5.
- [ ] 1.2 `pkg/configuration/configuration.go`: add `Unknown map[string]interface{}` (`json:"-" mapstructure:",remain"`) and the removed-key check of design D2 in `ValidateParams`.
- [ ] 1.3 `pkg/configuration` tests (`zzz_http_timeout_test.go`, `zzz_waf_body_test.go`, `zzz_configuration_test.go`): defaults for all seven keys; `500ms` / `1.5s` accepted; `0s`, `-1s`, `2`, `soon` rejected with an error starting with the field name, one case per key; one knob does not move another; each removed key (and a mixed-case spelling) in `Unknown` fails with the configured key and its replacement in the message; another unknown key passes. Verify: `go test ./pkg/configuration/`; mutation: drop one key from the validation table, its case fails; make the removed-key match case-sensitive, the mixed-case case fails.

## 2. LAPI

- [ ] 2.1 `pkg/lapi/client_http.go`: design D3 (one `*http.Transport`, live and background clients, `httpTimeout` / `streamTimeout` in `fieldsDiffer` and the `lapi transport replaced` log, `sendQuery` takes the client). `pkg/lapi/client_decisions.go` `queryLiveDecisions` uses the live client; `client_stream.go` `fetchAndApplyStreamDecisions`, `getToken` and `client_metrics.go` reporter `query` use the background client. Verify: `go build ./...`.
- [ ] 2.2 `pkg/lapi/identity.go`: `ownership` carries `HTTPTimeout` and `StreamTimeout` as parsed `time.Duration`. Verify: `go build ./...`.
- [ ] 2.3 `pkg/lapi` tests (`zzz_session_test.go`, `zzz_decisionstore_test.go`, `zzz_metrics_test.go`, plus a split test): changing only `lapiHttpTimeout` or only `lapiStreamTimeout` changes the ownership key and leaves `SessionHex` unchanged; `2s` and `2000ms` give equal keys; with `lapiHttpTimeout` `200ms` and `lapiStreamTimeout` `5s` against an `httptest` LAPI that answers after 1 second: a none-mode lookup fails in well under 1 second, a stream pull succeeds, a metrics push succeeds. Verify: `go test ./pkg/lapi/`; mutation: route the stream pull through the live client, the stream case fails; route the lookup through the background client, the lookup case fails; drop `StreamTimeout` from `ownership`, the key case fails.

## 3. AppSec

- [ ] 3.1 `pkg/appsec/client_http.go`, `client.go`, `query.go`, `session.go`, `test_client.go`: parsed `time.Duration` for the HTTP and body-read timeouts (design D4, D5); log fields as duration strings; `BodyReadTimeout() time.Duration`. Verify: `go build ./...`.
- [ ] 3.2 `pkg/appsec` tests (`zzz_timeout_test.go`, `zzz_session_test.go`, `zzz_gate_test.go`, `zzz_nil_transport_test.go`, `zzz_test_helpers_test.go`, `zzz_unknown_length_body_test.go`): key names and duration values; a sub-second `appsecHttpTimeout` (`300ms`) against a hanging listener returns the passthrough allow in well under 1 second; a timeout or body-read change gives a different ownership key; `2s` and `2000ms` give the same key. Verify: `go test ./pkg/appsec/`; mutation: build the client from the default instead of the config, the `300ms` case fails.

## 4. ModSec and captcha

- [ ] 4.1 `pkg/modsecurity/client.go`, `client_http.go`, `inspect.go`, `session.go`: `newHTTPClient(time.Duration)`, parsed body-read timeout, `BodyReadTimeout() time.Duration`, identity with durations. `pkg/captcha/session.go`: identity and `http.Client.Timeout` from the parsed `captchaSiteverifyHttpTimeout`. Verify: `go build ./...`.
- [ ] 4.2 Tests: `pkg/modsecurity/zzz_client_test.go`, `zzz_inspect_test.go` (key names, a `300ms` sidecar timeout, identity changes on either timeout); `pkg/captcha/zzz_owner_test.go` (`1s` gives a 1-second client Timeout, default 10 seconds). Verify: `go test ./pkg/modsecurity/ ./pkg/captcha/`.

## 5. Bouncer and root package

- [ ] 5.1 `pkg/bouncer/bouncer_serve_waf.go`: WARN texts name `appsecBodyReadTimeout` / `modsecBodyReadTimeout`; `handleBodyReadTimeoutServeHTTP` takes a `time.Duration` and logs attr `timeout` as a duration string; callers in `bouncer_serve_appsec.go`, `bouncer_serve_modsec.go`. Verify: `go build ./...`.
- [ ] 5.2 Tests: `pkg/bouncer/zzz_body_read_timeout_test.go` (WARN text and `timeout` attr), `zzz_bypass_captcha_test.go`, `zzz_bypass_rules_test.go`, `zzz_debug_attrs_test.go`; root `zzz_bouncer_logging_test.go`, `zzz_traefikemulator_test.go`. Verify: `go test ./pkg/bouncer/` and `go test -run 'Logging|TraefikEmulator' .`; yaegi only through CI (root package changed).

## 6. e2e configs

- [ ] 6.1 Real stack: `tests/e2e/real/config/docker-compose.test.yml` labels `...HttpTimeout=${HTTP_TIMEOUT_SECONDS:-30}s`; `tests/e2e/real/config/dynamic/*.yml` and the configs rendered in `tests/e2e/real/instance_severance.Tests.ps1` use the new keys with units (`"2"` -> `2s`, `10` -> `10s`, `20` -> `20s`); comments and `-Because` texts in `modsec.Tests.ps1`. The harness parameter `-HttpTimeoutSeconds` / `HTTP_TIMEOUT_SECONDS` stays. Verify: `git grep -n -i -E "HttpTimeoutSeconds|BodyReadTimeoutSeconds" -- tests` lists only the harness parameter and the removed-key router of 6.3.
- [ ] 6.2 Mock: `tests/e2e/mock/scenarios/appsec/dynamic.yml` (`appsecBodyReadTimeout: 2s`) and the comment in `run.sh`. Verify: diff review (the mock harness runs on Linux CI).
- [ ] 6.3 New real e2e case: a router in an existing dynamic file of the appsec Pester domain whose bouncer middleware sets `appsecHttpTimeoutSeconds: "2"`, and an `It` in `tests/e2e/real/appsec.Tests.ps1` modelled on `rate_limit.Tests.ps1` "Should not serve a router whose bucket sets algorithm": 404, and `Get-ContainerLogLines` finds the router name plus `appsecHttpTimeoutSeconds` and `appsecHttpTimeout`. Verify: ports 8080 and subnet 172.28.0.0/16 free, `pwsh -File tests/e2e/real/Test-Integration.ps1 -HttpTimeoutSeconds 60 -SkipDockerCleanup -TestPath tests/e2e/real/appsec.Tests.ps1,tests/e2e/real/instance_severance.Tests.ps1` green, then `docker compose -f tests/e2e/real/config/docker-compose.test.yml -p crowdsec-bouncer-e2e down -v --remove-orphans`.

## 7. Docs and devdocs

- [ ] 7.1 `docs/configuration.md` (keys, defaults, duration format, `lapiStreamTimeout`, which LAPI calls each covers), `README.md` feature bullets, `docs/failure-modes.md`, `docs/how-it-works.md`, `docs/modsecurity.md`, `docs/how-to/streaming-request-bodies.md`, `docs/how-to/verdict-in-access-logs.md`, `docs/recaptcha-enterprise.md`. Present tense only; no removed-key notes (the migration table lives in the PR body). Verify: `git grep -n -i -E "HttpTimeoutSeconds|BodyReadTimeoutSeconds" -- README.md docs` is empty.
- [ ] 7.2 Devdocs `knowledge/devdocs/` packets listed in `explore.md` (`core_plugin_lapi_connection.md` gains the two-client transport) and the debt note `knowledge/debt/2026-11-23-appsec-call-ignores-inbound-cancel.md`. Verify: same grep over `knowledge/devdocs knowledge/debt` is empty.

## 8. Checks

- [ ] 8.1 `go vet` on the touched packages and golangci-lint on the touched files if available. Verify: clean.
