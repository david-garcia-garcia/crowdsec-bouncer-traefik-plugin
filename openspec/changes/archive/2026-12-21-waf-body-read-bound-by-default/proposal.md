## Why

The round-1 change (`openspec/changes/archive/2026-11-23-waf-inspect-unknown-length-body/`) makes both WAF legs read every request body, including bodies without `Content-Length`, and maps `appsecBodyLimit <= 0` to 10 MiB. Reading every body is only safe if no default configuration reads an unbounded body, and nothing proves that end to end today. The unit tests cover `wafhop.ReadBody` with explicit limits, not the path from an omitted key through `CreateConfig`, `New`, and `ServeHTTP`. The owner's round-2 spec for PR #237 makes that proof mandatory. It also asks for a README bullet, for docs in present tense, and for the release notes to carry the breaking changes. Upstream origin: issue https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/405 and PR https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/434.

## What Changes

- New live promise in the shared WAF read: before the plugin hands a request to `next` or answers it, it reads at most the largest limit among the WAF legs the router runs, plus one byte. This holds whatever the `Content-Length`, transfer encoding, or HTTP version. With no body setting configured, the bound is 10485761 bytes with AppSec, 8388609 with ModSec (which then answers 413), and 10485761 with both. The plugin reads a whole body past those values only when the operator sets a limit at least as large as the body.
- A new root-package test drives real `CreateConfig()` + `New()` + `ServeHTTP` with a lazily generated, byte-counting 2 GiB body and asserts that bound for each case in the round-2 spec. It runs natively and under Yaegi through the existing `yaegi test` job.
- README "What changed" gains one bullet on inspecting bodies without `Content-Length` under a per-WAF read timeout, with the `bypassAppsec` / `bypassModsec` advice and a link to `docs/how-to/streaming-request-bodies.md`.
- Docs lines this branch added that describe change history are rewritten in present tense. The `appsecBodyLimit` upgrade note leaves `docs/configuration.md`; the release notes (card `Operators.` line, PR body) carry it.
- No production code change. No new key. Key names stay `appsecBodyReadTimeoutSeconds` / `modsecBodyReadTimeoutSeconds`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_wafhop_shared-request`: ADDED requirement "A request body is read to at most the largest WAF limit plus one byte", with scenarios for omitted, zero, and negative `appsecBodyLimit`, omitted `modsecBodyLimit`, both legs on one router, and an explicit larger limit.

## Impact

- Tests: one new root-package test file (package `crowdsec_bouncer_traefik_plugin`). No change under `pkg/`.
- Docs: `README.md`, `docs/configuration.md`, `docs/failure-modes.md`, `docs/how-it-works.md`, `docs/how-to/streaming-request-bodies.md`, `knowledge/devdocs/core_plugin_modsecurity_inspect.md`.
- Release notes: the delivery card's `Operators.` line, starting `Breaking:`, lists three things. `appsecBodyLimit` 0 or negative means 10 MiB. Streaming routes need a bypass rule or a higher timeout. The failure actions do not cover the client's body. The codereview delivery axis writes that line.
- Operators: no behaviour change beyond the round-1 change.
