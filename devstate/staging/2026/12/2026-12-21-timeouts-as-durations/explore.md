# Explore

## Concepts
- Upstream origin: [maxlerebourg/crowdsec-bouncer-traefik-plugin#419](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/419) (millisecond AppSec timeout) and issue [#388](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/388). The fork already has one timeout per leg; this change makes them Go durations, lowers two defaults and splits LAPI.
- `pkg/configuration/configuration.go`: `Config` holds six int64 `*Seconds` timeout fields; `New()` sets defaults (HTTP 10, body read `DefaultBodyReadTimeoutSeconds` 30); `ValidateParams` rejects each below 1 (`requiredInt1`). `RateLimitSyncRateDuration` is the existing duration-string parser (trim, `time.ParseDuration`, error prefixed with the Go field name).
- Key matching: Traefik decodes plugin config with mapstructure, no `TagName`, so a YAML key maps to the Go field name case-insensitively; json tags do not matter (`knowledge/research/ext_traefik_plugins_config-decode`). New field names must spell the new keys: `AppsecHTTPTimeout`, `ModsecHTTPTimeout`, `LapiHTTPTimeout`, `LapiStreamTimeout`, `CaptchaSiteverifyHTTPTimeout`, `AppsecBodyReadTimeout`, `ModsecBodyReadTimeout`. Fields stay `string` (Traefik sets no string-to-duration hook; file-provider scalars arrive as strings).
- Consumers of the timeouts, each also in its leg's shared-instance identity:
  - LAPI: `pkg/lapi/client_http.go` `newTransport` (one `http.Client`, `Timeout` from `LapiHTTPTimeoutSeconds`, stored `httpTimeoutSeconds` for `fieldsDiffer` and the `lapi transport replaced` log); identity `pkg/lapi/identity.go` `ownership.HTTPTimeoutSeconds` (Open key, not `SessionHex`).
  - AppSec: `pkg/appsec/client_http.go` (`Timeout`, `fieldsDiffer`, log), `pkg/appsec/client.go` (`bodyReadTimeout`), identity `pkg/appsec/session.go`.
  - ModSec: `pkg/modsecurity/client.go` (`newHTTPClient(seconds)`, `bodyReadTimeout`, `BodyReadTimeoutSeconds()`), identity `pkg/modsecurity/session.go`.
  - Captcha: `pkg/captcha/session.go` (identity field and `http.Client.Timeout`).
  - Body-read answer: `pkg/bouncer/bouncer_serve_waf.go` (WARN messages name the keys; `handleBodyReadTimeoutServeHTTP(..., timeoutSeconds int64)`), callers `pkg/bouncer/bouncer_serve_appsec.go`, `pkg/bouncer/bouncer_serve_modsec.go`; `pkg/appsec/test_client.go` uses the default constant.
- LAPI calls, all through `sendQuery` over the one stored transport. Roots searched: `pkg/lapi` (non-test) for `sendQuery(`, `crowdsecQuery(`, `getToken(`, `.query`; 4 call sites:

  ```
  request path (handler goroutine)            background (tickers / startup)
  LookupRemediation -> LiveLookup             startStream -> getToken (alone startup)
    -> queryLiveDecisions                     handleStreamTicker -> fetchAndApplyStreamDecisions
       client_decisions.go:117 crowdsecQuery     client_stream.go:116 crowdsecQuery (stream + alone CAPI pulls,
                                                   incl. the first pull after startup; 401 -> getToken replay)
                                              handleMetricsTicker -> reportMetrics
                                                 client_metrics.go:83 client.crowdsecQuery (metrics push)
                                              getToken client_http.go:199 sendQuery (CAPI login, alone only)
  ```
  The alone-mode 401 renewal only happens in alone mode, which has no live lookups, so renewal is always background.
- Inventory of the old keys (`git grep -i -E "HttpTimeoutSeconds|BodyReadTimeoutSeconds"`, excluding `devstate/` and archived changes), by area:
  - Code: `pkg/configuration/configuration.go` (21), `pkg/lapi/client_http.go`, `pkg/lapi/identity.go`, `pkg/appsec/{client.go,client_http.go,query.go,session.go,test_client.go}`, `pkg/modsecurity/{client.go,inspect.go,session.go}`, `pkg/captcha/session.go`, `pkg/bouncer/{bouncer_serve_waf.go,bouncer_serve_appsec.go,bouncer_serve_modsec.go}`.
  - Unit tests: `pkg/configuration/{zzz_http_timeout_test.go,zzz_waf_body_test.go,zzz_configuration_test.go}`, `pkg/lapi/{zzz_session_test.go,zzz_decisionstore_test.go,zzz_metrics_test.go}`, `pkg/appsec/{zzz_timeout_test.go,zzz_session_test.go,zzz_gate_test.go,zzz_nil_transport_test.go,zzz_test_helpers_test.go,zzz_unknown_length_body_test.go}`, `pkg/modsecurity/{zzz_client_test.go,zzz_inspect_test.go}`, `pkg/captcha/zzz_owner_test.go`, `pkg/bouncer/{zzz_body_read_timeout_test.go,zzz_bypass_captcha_test.go,zzz_bypass_rules_test.go,zzz_debug_attrs_test.go}`, root `zzz_bouncer_logging_test.go`, `zzz_traefikemulator_test.go`.
  - Real e2e: `tests/e2e/real/config/docker-compose.test.yml` (37 labels, value `${HTTP_TIMEOUT_SECONDS:-30}`), `tests/e2e/real/config/dynamic/{action-rules,appsec-full-duplex,appsec-trace-id,bypass-captcha,captcha-appsec,captcha-providers,dynamic-scopes,lapi-backoff,modsec,rate-limit,waf-backoff,waf-dual}.yml`, `tests/e2e/real/instance_severance.Tests.ps1` (rendered configs, incl. a 10 -> 20 LAPI timeout change), `tests/e2e/real/modsec.Tests.ps1` (comments/`-Because` text). The harness parameter `Test-Integration.ps1 -HttpTimeoutSeconds` / `HTTP_TIMEOUT_SECONDS` (also in `.github/workflows/e2e.yml`, `captcha.Tests.ps1`, `mode_none.Tests.ps1`, `mode_stream.Tests.ps1`) is a test-harness knob, not a plugin key.
  - Mock e2e: `tests/e2e/mock/scenarios/appsec/dynamic.yml` (2), `tests/e2e/mock/scenarios/appsec/run.sh` (comment).
  - Docs: `README.md` (2 feature bullets), `docs/configuration.md` (15), `docs/failure-modes.md`, `docs/how-it-works.md`, `docs/modsecurity.md`, `docs/how-to/streaming-request-bodies.md`, `docs/how-to/verdict-in-access-logs.md`, `docs/recaptcha-enterprise.md`. `examples/`: none.
  - Devdocs: `knowledge/devdocs/{build_e2e_real,core_plugin_appsec,core_plugin_lapi_connection,core_plugin_lapi_reclaim-key,core_plugin_middleware,core_plugin_middleware_captcha-assessments,core_plugin_middleware_captcha-eucaptcha-verify,core_plugin_middleware_config-validation,core_plugin_modsecurity_client,core_plugin_modsecurity_inspect,core_plugin_wafhop_shared-request}.md`; debt note `knowledge/debt/2026-11-23-appsec-call-ignores-inbound-cancel.md`. Research `.sources` extracts are third-party quotes: unchanged.
  - Specs: `openspec/specs/{build_e2e_pester_crowdsec-stack,core_plugin_appsec_client,core_plugin_appsec_failure-action,core_plugin_lapi_admission-gate,core_plugin_lapi_connection,core_plugin_lapi_reclaim-key,core_plugin_middleware_bouncer,core_plugin_middleware_captcha-assessments,core_plugin_middleware_captcha-eucaptcha-verify,core_plugin_middleware_config-validation,core_plugin_modsecurity_client,core_plugin_modsecurity_inspect,core_plugin_wafhop_shared-request}/spec.md`.
- Reproduce / measure (Traefik unknown-key behaviour): measured on `traefik:v3.7.19` in Docker with this worktree as a local plugin and a throwaway local probe plugin (file provider, four routers):
  - bouncer + unknown key `appsecHttpTimeoutMilliseconds: 2` -> router built, request answered (403 from the LAPI failure action against an unreachable LAPI); Traefik logs nothing about the key (it appears once, in the DEBUG `Configuration received` dump).
  - bouncer + `lapiHttpTimeoutSeconds: 0` -> `ERR ... router.go:266 error="LapiHTTPTimeoutSeconds: cannot be less than 1"`, router answers 404.
  - probe plugin with `Unknown map[string]interface{} \`mapstructure:",remain"\`` + `appsecHttpTimeoutSeconds: 2` -> `New` sees the key as configured; `ERR ... error="remainprobe: unknown config keys [appsecHttpTimeoutSeconds]"`, router 404.
  - probe plugin with known keys only -> router built (502 from the dead backend).
  Source agrees: `traefik@v3.7.19 pkg/plugins/middlewareyaegi.go` `createConfig` sets no `ErrorUnused`. So Traefik silently ignores a removed key, and the plugin can see leftover keys through a `,remain` field.
- Outside facts: `knowledge/research/ext_traefik_plugins_config-decode` (updated this run with the v3.7.19 source check and both measurements).

## Decisions
- Config: the seven keys are `string` fields holding Go durations; one parser (trim, `time.ParseDuration`, then `> 0`) used by `ValidateParams` and by the accessors the legs call, as `RateLimitSyncRateDuration` does. Errors start with the Go field name (`AppsecHTTPTimeout: ...`), like every other `ValidateParams` error. A bare number (`"2"`) fails with the parser's "missing unit" error.
- Defaults: `appsecHttpTimeout` `2s`, `modsecHttpTimeout` `10s`, `lapiHttpTimeout` `2s`, `lapiStreamTimeout` `60s`, `captchaSiteverifyHttpTimeout` `10s`, `appsecBodyReadTimeout` / `modsecBodyReadTimeout` `30s` (owner table).
- Removed keys: `Config` gains one `mapstructure:",remain"` map (json `-`, not part of any identity); `ValidateParams` fails when it holds any of the six removed keys (case-insensitive), with an error that names the key as configured and its replacement. Other leftover keys keep today's behaviour (see Open questions).
- LAPI split by call site: `lapiHttpTimeout` covers `queryLiveDecisions` (live and none lookups on the request path). `lapiStreamTimeout` covers every background call: stream pulls (stream and alone, the first pull after startup included), CAPI login (`getToken`, at alone startup and on a 401 replay), and the metrics push.
- LAPI mechanism: `transport` keeps one `*http.Transport` (one connection pool, one TLS config) and two `*http.Client` values over it, one per timeout; `sendQuery` takes the client to use, live lookups pass the request-path client, the stream, login and metrics paths pass the background client. `fieldsDiffer`, `closeIdle` and the `lapi transport replaced` log carry both timeouts.
- Identity: each leg identity stores the parsed `time.Duration` (not the string), so `2s` and `2000ms` share an instance. LAPI ownership carries both `httpTimeout` and `streamTimeout`; `SessionHex` keeps excluding timeouts.
- Logs and messages print durations as Go duration strings and name the new keys (body-read WARN text, `lapi transport replaced`, AppSec transport log).
- e2e: labels become `${HTTP_TIMEOUT_SECONDS:-30}s`; the harness parameter keeps its name. One real e2e case proves the removed-key failure end to end on Traefik (router not served, Traefik logs the error naming the key).
- Rejected: aliases or a fallback from the old keys (owner decision: none).
- Rejected: per-request `context.WithTimeout` for the LAPI split (needs a cancel after the body read on every path; two clients over one transport keep `http.Client.Timeout` semantics, which already cover the body read).
- Rejected: two separate `http.Transport` values (would split the connection pool and duplicate TLS setup for one LAPI host).
- Rejected: `time.Duration` config fields (Traefik's decoder has no string-to-duration hook).
- Rejected: failing on every leftover key (broader than this change; any stale or misspelled key from earlier releases would stop routers).
- Live contract: `core_plugin_middleware_config-validation`, `core_plugin_lapi_connection`, `core_plugin_lapi_reclaim-key`, `core_plugin_lapi_admission-gate`, `core_plugin_appsec_client`, `core_plugin_appsec_failure-action`, `core_plugin_modsecurity_client`, `core_plugin_modsecurity_inspect`, `core_plugin_wafhop_shared-request`, `core_plugin_middleware_bouncer`, `core_plugin_middleware_captcha-assessments`, `core_plugin_middleware_captcha-eucaptcha-verify`, `build_e2e_pester_crowdsec-stack`.

## Open questions
- Q: Should the plugin itself fail at startup when a removed timeout key is present, given Traefik silently ignores it?
  Rank: additive incidental — adds one `,remain` field and one check in `ValidateParams`; no requirement line asks for a failure (the spec only asks for the migration table when Traefik ignores the key)
  Decision: assumed — yes, for the six keys this change removes only: the router fails with an error naming the configured key and its replacement (measured: Traefik v3.7.19 ignores unknown keys silently, and a `,remain` field lets `New` see them). A silent fallback to the new `2s` defaults after an upgrade is the failure this prevents. The PR body still carries the migration table. Owner may prefer silent ignore plus the table only.
  By: explore
- Q: Should leftover keys other than the six removed ones (typos, keys removed in earlier releases) also be reported?
  Rank: additive incidental — would add a log line or an error on keys no criterion names
  Decision: assumed — not taken; they stay silently ignored as today. A WARN listing them is a cheap follow-up the owner can ask for.
  By: explore
- Q: Does Traefik v3.7.19 report or silently ignore a removed plugin key?
  Rank: additive asked — decides the migration path; Owner decision line "Verify in explore whether Traefik reports or silently ignores a removed key"
  Decision: resolved — silently ignored (measured on `traefik:v3.7.19`, and `createConfig` sets no `ErrorUnused`). Evidence in Concepts and `knowledge/research/ext_traefik_plugins_config-decode`.
  By: explore
- Q: Which LAPI calls use `lapiHttpTimeout` and which use `lapiStreamTimeout`?
  Rank: bounded asked — changes the LAPI transport used by 4 enumerated `sendQuery` call sites (roots: `pkg/lapi` non-test), all migrated here; Owner table row `lapiStreamTimeout` ("decide in explore, proposal: background group")
  Decision: resolved — live/none lookups use `lapiHttpTimeout`; stream pulls (incl. startup), CAPI downloads and login in alone mode, and the metrics push use `lapiStreamTimeout`, as the owner proposed.
  By: explore
- Q: Two `http.Client` values over one transport, or per-request deadlines?
  Rank: bounded asked — same 4 call sites; Owner table row `lapiStreamTimeout`
  Decision: assumed — two clients sharing one `*http.Transport`; the leg stays one shared instance and both timeouts join its Open key.
  By: explore
- Q: Should equal durations written differently (`2s`, `2000ms`) share a leg instance?
  Rank: additive asked — identity payload fields this change rewrites; Owner decision line "every leg timeout join the shared-instance identity of their leg"
  Decision: assumed — yes: identities store the parsed `time.Duration`.
  By: explore
- Q: Do the lower defaults (`2s` AppSec and LAPI request path) change behaviour for configs that never set a timeout?
  Rank: additive asked — default values; Owner decision table (Default column)
  Decision: resolved — yes, by owner decision: those calls fail sooner and the leg's failure action applies after 2s. The PR body states it next to the migration table.
  By: explore
