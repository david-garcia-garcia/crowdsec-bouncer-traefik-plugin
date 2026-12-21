## Why

The plugin already sends `Cache-Control: no-cache, no-store` on every ban and on the captcha page and redirects. Two responses it relays from a WAF carry no Cache-Control of their own unless the WAF sends one: an AppSec envelope it relays (for example an unknown action with a body) and a ModSec sidecar block (3xx/4xx). A 301, 404 or 405 is heuristically cacheable (RFC 9111), so a shared cache in front of Traefik can store a block page and serve it to other visitors. Upstream origin: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/458 (commit `c2a052eb`, "mark the ban, captcha and AppSec challenge responses no-store").

## What Changes

- A relayed AppSec response gets `Cache-Control: no-cache, no-store` as a default, set before `user_headers` are copied. A `user_headers` Cache-Control replaces it, so CrowdSec's `public, max-age=3600` on `fpscanner.js` and `pow-worker.js` stays.
- A ModSec block gets the same default, set before the sidecar headers are copied. A sidecar Cache-Control replaces it.
- No new setting. Plugin-written non-ban answers (404 on an unanswered challenge path, 413, body-read timeout) are unchanged.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_appsec_bot-detection`: ADDED "Relayed AppSec responses default to no-store".
- `core_plugin_modsecurity_inspect`: ADDED "Copied block defaults to no-store".

## Impact

- Code: `pkg/bouncer/bouncer_serve_appsec_verdict.go` (`handleAppsecResponseServeHTTP`), `pkg/modsecurity/inspect.go` (`WriteBlock`).
- Tests: unit tests in `pkg/bouncer` and `pkg/modsecurity`; assertions added to existing `It` blocks in `tests/e2e/real/appsec.Tests.ps1` and `tests/e2e/real/modsec.Tests.ps1`.
- Devdocs: `knowledge/devdocs/core_plugin_appsec.md` (relay), `knowledge/devdocs/core_plugin_modsecurity_inspect.md` (`WriteBlock`).
- Operators: a cache in front of Traefik does not store relayed AppSec pages or ModSec block pages that carry no Cache-Control. Challenge scripts stay cacheable.
