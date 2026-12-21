# Devdocs impact
change: waf-body-read-bound-by-default

Round 2. Pin: `origin/master...09f64f1d` (94 reviewable paths, 24 under `devstate/` left out), the whole PR: round 1 (`waf-inspect-unknown-length-body`, archived), the master merge (#231, #236, #238, #248, #249), and round 2. `git_sync` with master: already up to date. Skipped as units: tests, compose fixtures, `knowledge/research/` (research store), archived change folders. Operator docs (`README.md`, `docs/`) checked for coherence with the merged master and for present-tense wording; no change needed there.

## Units
- Body read deadline (shared WAF body read) — pattern — `pkg/wafhop/body.go` (`ReadBody`, `ErrBodyReadTimeout`, `cutBodyRead`); spec `core_plugin_wafhop_shared-request`
- Body read bound (at most the largest leg limit plus one byte) — pattern — `zzz_servehttp_body_read_bound_test.go` (`TestServeHTTP_BodyReadBound`); change spec `openspec/changes/waf-body-read-bound-by-default/specs/core_plugin_wafhop_shared-request`
- WAF client-body answers — pattern — `pkg/bouncer/bouncer_serve_waf.go` (`handleBodyReadTimeoutServeHTTP`, `error:body-read-timeout`); spec `core_plugin_middleware_bouncer`
- AppSec Client (Query body path, identity, body limit) — subsystem — `pkg/appsec/query.go`, `client.go`, `session.go`; specs `core_plugin_appsec_client`, `core_plugin_appsec_failure-action`
- ModSec inspect — subsystem — `pkg/modsecurity/inspect.go`; spec `core_plugin_modsecurity_inspect`
- ModSec Client (ownership key) — subsystem — `pkg/modsecurity/session.go`; spec `core_plugin_modsecurity_client`
- Config validation (two read-timeout keys, `appsecBodyLimit`) — subsystem — `pkg/configuration/configuration.go`; spec `core_plugin_middleware_config-validation`

## Findings
- [x] stale-usage  Body read bound — `core_plugin_wafhop_shared-request` had no pointer to the end-to-end bound test added in round 2
  Produced: Gotcha (one request reads at most the largest leg limit plus one byte, also with every limit omitted and with `appsecBodyLimit` `0` or negative; keep `TestServeHTTP_BodyReadBound` green) and the test file under Key files.
- [x] stale-usage  ModSec inspect — `core_plugin_modsecurity_inspect` said `modsecUnhealthyBackOffPeriodSecs` defaults to 0 and that AppSec's failure-action default is `ban`; both changed with #236 (default 10; AppSec `passthrough`)
  Produced: the debounce line now names period `0` as the no-gate case; the Gotcha reads "`passthrough`, as for AppSec and unlike LAPI (`ban`)".
- [x] stale-usage  ModSec Client — `core_plugin_modsecurity_client` described a removed setting ("`modsecDenyVerbsWithBody` is gone")
  Produced: "There is no method list and no deny-verbs setting for bodies."
- [x] stale-usage  `build_e2e_real` (harness packet, not a runtime unit; measured because the diff adds cases to it) — the `modsec.Tests.ps1` bullet lacked the HTTP/2 unknown-length cases and `/modsec-stall`, and the packet did not name `Invoke-H2cUnknownLengthRequest`
  Produced: cases and route in the `modsec.Tests.ps1` bullet; Gotcha for `Invoke-H2cUnknownLengthRequest` (h2c through .NET `HttpClient`, `-StallSeconds`, `ElapsedMs`; the curl shipped on Windows has no HTTP/2).
- [x] stale-usage  `build_e2e_mock` (harness packet) — the mocklapi AppSec verdict list missed the `a=0` body block the new unknown-length cases rely on; no note on timing a stalled body
  Produced: `a=0` body → 403 in the verdict bullet; Gotcha for piping a stalled body into curl from stdin and asserting the access-log elapsed ms (`assert_access_log_answered_within`); `tests/e2e/mock/scenarios/appsec/` under Key files.

Round 1 findings (Body read deadline and Body read timeout Language, AppSec / ModSec / config-validation / middleware usage) re-checked against the code at `09f64f1d`: every named symbol and signature exists (`ReadBody(req, limit, mode, ctrl, timeout)`, `Query(req, pol, ctrl)`, `Inspect(req, ctrl)`, `answerAppsecQueryError(..., bodyReadTimeoutSeconds)`, `BodyReadTimeoutSeconds()`, `EffectiveAppsecBodyLimit`, `DefaultBodyReadTimeoutSeconds`). No new finding.

## Notes
- Local-path scrub over the whole PR diff (code, docs, knowledge, openspec, devstate, commit messages): removed a local Go install path from `knowledge/research/std_go_net-http_body-read-deadline/notes.md` and two "session scratchpad" mentions from `explore.md` (now "kept outside the repository" and "local throw-away probe"). No user folder, session id, or tool attribution remains. Repository URLs (`github.com/<owner>/<repo>`) are public and stay.
- Out of scope, pre-existing on master: `openspec/specs/core_plugin_appsec_failure-action/spec.md` requirement "Three AppSec block booleans are removed" and `docs/configuration.md` "(was …)" defaults describe history. Not changed here (spec librarian / docs owner call).
