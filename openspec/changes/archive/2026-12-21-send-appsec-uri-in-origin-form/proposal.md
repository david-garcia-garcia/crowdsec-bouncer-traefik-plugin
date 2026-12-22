## Why

CrowdSec v1.8.3 parses `X-Crowdsec-Appsec-Uri` with `url.ParseRequestURI` and drops every request whose URI carries a scheme (`malformed_uri`, then a WAF block and an LAPI alert). The plugin sends an absolute URL there, so on v1.8.3 every AppSec request is blocked; on the real e2e stack 6 of 17 AppSec cases failed with 403. Upstream fixed the same bug: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/462, https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/463.

The absolute form existed so CrowdSec would mark `__crowdsec_challenge` `Secure` under https. With origin-form CrowdSec no longer sees the scheme, so the bouncer adds `Secure` itself.

## What Changes

- `X-Crowdsec-Appsec-Uri` carries origin-form: the escaped path (a valid encoded path is kept) plus `?query` when present, `/` for an empty path. It never carries the scheme or the host, whatever the inbound request form (HTTP/1.1 origin-form or absolute-form, HTTP/2).
- The inbound-request value exposes that origin-form URI as a constructor snapshot. The absolute client-facing URL is no longer part of that value (its only consumer was this header).
- When the bouncer relays an AppSec envelope (bot-detection `challenge`, or an unknown action with a page), each `user_cookies` entry gets `; Secure` appended when the inbound-request scheme is `https` and the entry has no `Secure` attribute. Detection reads attribute names, case-insensitive, not a substring. Nothing else in the cookie is rewritten; under `http` the entry is relayed unchanged. This holds for any CrowdSec version that answers.
- The real e2e stack runs `crowdsecurity/crowdsec:v1.8.3` (single version) and every Pester domain passes on it.
- **Not BREAKING** for operators: no configuration change. CrowdSec v1.8.2 accepts origin-form too (it reads the header with `url.Parse`), and the official AppSec protocol example sends `/login`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_appsec_client`: removes "AppSec URI is the inbound-request absolute URL"; adds "AppSec URI is the inbound-request origin-form URI".
- `core_plugin_clientrequest_inbound-request`: removes "Absolute client-facing URL uses constructor scheme"; adds "Origin-form request URI is a constructor snapshot". The live Purpose line (edited in this change, OpenSpec ignores Purpose on a delta) names the origin-form URI and the scheme readers.
- `core_plugin_appsec_bot-detection`: "Challenge is relayed to the client" adds the `Secure` rule for relayed `user_cookies`.
- `build_e2e_pester_crowdsec-stack`: the CrowdSec tag of the real stack is `v1.8.3` ("CI runs Pester and mock as separate jobs", "Real stack covers AppSec bot-detection challenge").

## Impact

- `pkg/clientrequest/request.go` (origin-form snapshot and getter; absolute URL snapshot removed), `pkg/appsec/query.go` (URI header), `pkg/bouncer/bouncer_serve_appsec_verdict.go` (cookie relay).
- Tests: `pkg/clientrequest/zzz_request_test.go`, `pkg/appsec/zzz_query_test.go`, `pkg/bouncer/zzz_dual_cookie_secure_test.go`.
- Real e2e: `tests/e2e/real/config/docker-compose.test.yml` (CrowdSec image), comments in `tests/e2e/real/origin_scheme.Tests.ps1`, `tests/e2e/real/config/appsec-configs/e2e-origin-scheme-grant.yaml`, `tests/e2e/real/appsec.Tests.ps1`.
- Devdocs: `knowledge/devdocs/core_plugin_clientrequest_inbound-request.md`, `knowledge/devdocs/core_plugin_appsec.md`, `knowledge/devdocs/build_e2e_real.md`.
- Out: example and root compose CrowdSec tags, other AppSec cookie attributes (SameSite, Domain, Path), the captcha gate cookie (already `Secure` from the scheme), the stale Traefik pin and "match the examples" clause of the Pester stack spec (`knowledge/debt/2026-12-20-pester-stack-spec-image-pins.md`).
