# Explore

## Concepts
- `handleAppsecResponseServeHTTP` (`pkg/bouncer/bouncer_serve_appsec_verdict.go`): the only AppSec relay. `answerAppsecVerdict` sends it a `challenge` with a body (page, `fpscanner.js`, `pow-worker.js`, submit JSON, 307 grant) and an unknown action with a body. It copies `user_headers` with replace-per-name (`rw.Header()[canonical] = values`), so a default set before that loop is overwritten by an AppSec Cache-Control and kept otherwise.
- `modsecurity.WriteBlock` (`pkg/modsecurity/inspect.go`): the only ModSec relay (sidecar 3xx/4xx). It deletes every name the sidecar sends, then copies the sidecar end-to-end headers except `Server`. A default set on `rw` before that loop survives unless the sidecar sends `Cache-Control`. One caller: `pkg/bouncer/bouncer_serve_modsec.go` `serveModSec`.
- Existing `no-cache, no-store` writers: `pkg/bouncer/bouncer_serve_remediation.go` (every ban, rate-limit ban included) and `pkg/captcha/captcha.go` (page and redirects). Literal `"no-cache, no-store"` appears in both packages; no shared constant.
- Relay paths searched: every `rw.WriteHeader` / `io.Copy(rw` / `rw.Write(` outside tests in `pkg/` (roots: `pkg/`, `*.go`). Only the two relays above plus the ban and captcha writers. Plugin-written non-ban answers (`http.NotFound` on an unanswered challenge path, `http.Error` 413, body-read timeout) are not relays.
- Reproduce: not reproduced at runtime; read in code. Neither relay sets Cache-Control, and no relay test asserts it (`TestAppsecUnknownAction_withBodyIsRelayed`, `TestHandleNextServeHTTPRelaysStructuredAppsecChallenge`, `TestWriteBlock_copiesEndToEndHeadersAndBody`, `TestServeHTTP_modsecBlockRelaysSidecarPage`).
- Outside facts: CrowdSec `pkg/appsec/appsec.go` (default branch, checked through GitHub code search) answers `fpscanner.js` and `pow-worker.js` with `Cache-Control: public, max-age=3600` in the challenge envelope headers. The e2e stack pins `crowdsecurity/crowdsec:v1.8.3`; the owner spec states the same for v1.8.2/v1.8.3. In-tree research: `knowledge/research/ext_crowdsec_appsec_bot-detection` (envelope lists Cache-Control among `user_headers`), `knowledge/research/ext_crowdsec_bouncers_cache-control` (exact `no-cache, no-store`, no extra directives).

## Decisions
- AppSec: set `Cache-Control: no-cache, no-store` on `rw` at the start of the header block in `handleAppsecResponseServeHTTP`, before the `user_headers` loop. An AppSec Cache-Control replaces it; static challenge scripts keep `public, max-age=3600`.
- ModSec: set the same default inside `WriteBlock`, before the sidecar header copy. The existing delete-then-copy keeps a sidecar Cache-Control.
- Value: exactly `no-cache, no-store`, matching ban and captcha; no `private`, `max-age=0` or `Pragma`.
- Rejected: forcing no-store after the copy (breaks cacheable challenge scripts; owner decision says the responder wins).
- Rejected: setting the ModSec default in `serveModSec` before `WriteBlock` (works today, but couples the default to a caller; `WriteBlock` owns the relayed headers).
- Rejected: covering the plugin-written 404/413/timeout answers (out of scope in `requirement.md`).
- Live contract: `openspec/specs/core_plugin_appsec_bot-detection` (Challenge is relayed to the client) and `openspec/specs/core_plugin_modsecurity_inspect` (Copied block omits hop-by-hop response headers). Both gain the default.
- Tests: unit tests in `pkg/bouncer` and `pkg/modsecurity`. Cheap e2e assertions fit existing `It` blocks in `tests/e2e/real/appsec.Tests.ps1` (challenge page `no-store`, scripts `max-age=3600`) and `tests/e2e/real/modsec.Tests.ps1` (CRS 403 Cache-Control).

## Open questions
- Q: Should plugin-written non-ban answers (404 on an unanswered challenge path, 413, body-read timeout) also get no-store?
  Rank: additive incidental — would add headers to answers no criterion names; requirement lists them under Out of scope
  Decision: assumed — not taken. A 404 is heuristically cacheable, so this is a possible follow-up for the owner, not part of this change.
  By: explore
- Q: Does the CRS sidecar image (`owasp/modsecurity-crs:4.3.0-apache-alpine`) send its own Cache-Control on a 403 block?
  Rank: additive asked — adds one assertion to an existing e2e test; requirement Tests line "ModSec 404 without Cache-Control gets no-store"
  Decision: resolved — measured on the real e2e stack: the CRS 403 reaches the client with exactly `Cache-Control: no-cache, no-store`, the plugin default, so the image sends none. `modsec.Tests.ps1` asserts that value (directives compared sorted, because .NET reorders them when it parses the response).
  By: implement
- Q: Who owns the Cache-Control value: the plugin default or the responder?
  Rank: additive asked — new default on two existing writers, existing callers unchanged; Owner decision line "so the responder's own Cache-Control wins"
  Decision: resolved — the responder (AppSec `user_headers`, sidecar headers) wins; the plugin sets only the default. Spec deltas carry it as a scenario on each relay.
  By: propose
