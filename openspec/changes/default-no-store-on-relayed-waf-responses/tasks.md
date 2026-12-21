# Tasks

## 1. AppSec relay

- [ ] 1.1 `pkg/bouncer/bouncer_serve_appsec_verdict.go` `handleAppsecResponseServeHTTP`: set `Cache-Control: no-cache, no-store` before the `user_headers` loop. Verify: `go build ./...`.
- [ ] 1.2 `pkg/bouncer` tests (next to `TestAppsecUnknownAction_withBodyIsRelayed`): an unknown action with a body and no Cache-Control gets `no-cache, no-store`; a challenge whose `user_headers` carry `public, max-age=3600` (path `/crowdsec-internal/challenge/fpscanner.js`) keeps exactly that one value. Verify: `go test ./pkg/bouncer/`; mutation: move the Set after the loop, the max-age case fails; remove it, the unknown-action case fails.

## 2. ModSec block

- [ ] 2.1 `pkg/modsecurity/inspect.go` `WriteBlock`: set `Cache-Control: no-cache, no-store` on `rw` before the delete-then-copy of sidecar headers; update the doc comment. Verify: `go build ./...`.
- [ ] 2.2 `pkg/modsecurity/zzz_inspect_test.go`: a sidecar 404 without Cache-Control gives `no-cache, no-store`; a sidecar 403 with `Cache-Control: max-age=60` keeps exactly that one value. Verify: `go test ./pkg/modsecurity/`; mutation: remove the Set, the 404 case fails.

## 3. Real e2e (existing files only)

- [ ] 3.1 `tests/e2e/real/appsec.Tests.ps1`: in "Should serve the CrowdSec challenge page..." assert Cache-Control contains `no-store`; in "Should relay the challenge script <Script>..." assert Cache-Control contains `max-age=3600`. `tests/e2e/real/modsec.Tests.ps1`: in "Should relay the CRS 403..." assert `Cache-Control` is `no-cache, no-store` (if the CRS image sends its own, assert that value is kept instead and update the explore row). Verify: ports 8080 and subnet 172.28.0.0/16 free, `pwsh -File tests/e2e/real/Test-Integration.ps1 -HttpTimeoutSeconds 60 -SkipDockerCleanup -TestPath tests/e2e/real/appsec.Tests.ps1,tests/e2e/real/modsec.Tests.ps1` green, then `docker compose -f tests/e2e/real/config/docker-compose.test.yml -p crowdsec-bouncer-e2e down -v --remove-orphans`.

## 4. Devdocs

- [ ] 4.1 `knowledge/devdocs/core_plugin_appsec.md` (relay: default `no-cache, no-store` before `user_headers`, AppSec value wins) and `knowledge/devdocs/core_plugin_modsecurity_inspect.md` (`WriteBlock` sets the default before the copy; sidecar value wins). Present tense. Verify: both packets name the default and who wins.

## 5. Checks

- [ ] 5.1 `go vet ./pkg/bouncer/ ./pkg/modsecurity/` and golangci-lint on the touched files if available. Verify: clean.
