# Requirement
IssueKey: 2026-12-21-no-store-relay-modsec

Source: owner spec (`ticket/source.md`), copied in full below. Upstream origin: [maxlerebourg/crowdsec-bouncer-traefik-plugin#458](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/458) (commit c2a052eb, "mark the ban, captcha and AppSec challenge responses no-store").

---

# Default Cache-Control no-store on relayed AppSec responses and ModSec blocks

## Upstream origin
- Upstream PR: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/458 (commit c2a052eb, "mark the ban, captcha and AppSec challenge responses no-store")
- Cite it in the PR body.

## Facts (verified 2026-12-20)
- Already no-store in the fork (with tests): every ban (`pkg/bouncer/bouncer_serve_remediation.go:41`), captcha page and redirects (`pkg/captcha/captcha.go:136,155,237`).
- CrowdSec v1.8.2/v1.8.3 already send `Cache-Control: no-cache, no-store` on the challenge HTML and submit responses, and `public, max-age=3600` on the static challenge scripts (pow-worker.js, fpscanner.js), which must stay cacheable.
- Gaps: `handleAppsecResponseServeHTTP` (`pkg/bouncer/bouncer_serve_appsec_verdict.go`) relays only what AppSec sends (e.g. an unknown action with a body); `modsecurity.WriteBlock` (`pkg/modsecurity/inspect.go`) relays the sidecar status/page (a 301/404/405 is heuristically cacheable per RFC 9111).

## Owner decision (2026-12-20)
Set `Cache-Control: no-cache, no-store` as a DEFAULT before copying AppSec `user_headers` and before copying the sidecar headers, so the responder's own Cache-Control wins.
Tests: unknown AppSec action with body gets no-store; a `user_headers` `public, max-age=3600` is kept; ModSec 404 without Cache-Control gets no-store; a sidecar Cache-Control is respected.

---

## Current (code)
- Ban responses set `Cache-Control: no-cache, no-store`: `pkg/bouncer/bouncer_serve_remediation.go` (line 41), tested in `pkg/bouncer/zzz_bouncer_test.go` and `pkg/bouncer/zzz_rate_limit_test.go`.
- Captcha page and redirects set it: `pkg/captcha/captcha.go` (lines 136, 155, 237), tested in `pkg/captcha/zzz_servehttp_test.go` and `pkg/captcha/zzz_routing_test.go`.
- AppSec relay: `pkg/bouncer/bouncer_serve_appsec_verdict.go` `handleAppsecResponseServeHTTP` copies `user_headers` (replace per name), cookies, the remediation header and a Content-Type fallback, then writes the status and body. It sets no Cache-Control of its own.
- Relay entry: `pkg/bouncer/bouncer_serve_appsec_verdict.go` `answerAppsecVerdict` relays a `challenge` with a body and an unknown action with a body.
- ModSec block: `pkg/modsecurity/inspect.go` `WriteBlock` deletes every header name the sidecar sends, copies the sidecar end-to-end headers except `Server`, then the status and body. It sets no Cache-Control of its own. `Inspect` returns a block for sidecar 3xx/4xx.
- ModSec call site: `pkg/bouncer/bouncer_serve_modsec.go` `serveModSec` sets the remediation header, then calls `WriteBlock`.
- Existing relay tests: `pkg/bouncer/zzz_appsec_captcha_verdict_test.go` `TestAppsecUnknownAction_withBodyIsRelayed`; `pkg/bouncer/zzz_bouncer_test.go` `TestHandleNextServeHTTPRelaysStructuredAppsecChallenge`; `pkg/modsecurity/zzz_inspect_test.go` `TestWriteBlock_copiesEndToEndHeadersAndBody`; `pkg/bouncer/zzz_modsec_test.go` `TestServeHTTP_modsecBlockRelaysSidecarPage`. None asserts Cache-Control on a relay.
- Specs: `openspec/specs/core_plugin_appsec_bot-detection/spec.md` (Challenge is relayed to the client); `openspec/specs/core_plugin_modsecurity_inspect/spec.md` (Copied block omits hop-by-hop response headers). Neither mentions Cache-Control.
- CrowdSec challenge Cache-Control values (v1.8.2/v1.8.3): not found in this tree (external claim from the spec).

## Affected
- `pkg/bouncer/bouncer_serve_appsec_verdict.go`
- `pkg/modsecurity/inspect.go`
- Tests in `pkg/bouncer` and `pkg/modsecurity`
- `openspec/specs/core_plugin_appsec_bot-detection/spec.md`, `openspec/specs/core_plugin_modsecurity_inspect/spec.md`

## Out of scope (inferred, not taken)
- Plugin-written non-ban responses (the 404 on an unanswered challenge path, the 413 body-too-large, the body-read-timeout answer).
- Extra directives (`private`, `max-age=0`, `Pragma`), matching the existing ban and captcha choice.
- Overriding a Cache-Control that AppSec or the sidecar sends.

## Unknowns
- Whether CrowdSec v1.8.2/v1.8.3 really sends `public, max-age=3600` on the static challenge scripts through `user_headers` (explore checks the e2e stack or source).
- Whether the CRS sidecar image sends any Cache-Control on its 403 (decides whether a cheap e2e assertion is `no-cache, no-store`).
- Whether any other relayed response path lacks the default.

## Tensions
- Upstream #458 marks ban, captcha and the AppSec challenge no-store; the fork already covers ban and captcha, so only the relay gaps remain. The fork also adds ModSec (upstream has no ModSec leg).
- The default must not make the static challenge scripts uncacheable: the responder's Cache-Control wins, by owner decision.
