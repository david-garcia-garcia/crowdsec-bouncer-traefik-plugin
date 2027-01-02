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
