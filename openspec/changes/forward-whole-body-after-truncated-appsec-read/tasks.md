# Tasks

## 1. wafhop predicate

- [ ] 1.1 Add `wafhop.ReplayHasUnreadClientBody(httpReq *http.Request) bool` in `pkg/wafhop/body.go` (true only for a `*bufferedBody` with `complete` false; `complete` stays unexported; doc comment states the job), and verify with `go test ./pkg/wafhop/...`
- [ ] 1.2 Add `pkg/wafhop` unit tests for the predicate: nil body, a body no leg wrapped, a complete replay, a truncated `TruncateAtLimit` replay (true), and a truncated replay followed by a `RejectOverLimit` read of the rest (false). Verify with `go test ./pkg/wafhop/...` and `go vet ./pkg/wafhop/...`

## 2. Bouncer full-duplex call before next

- [ ] 2.1 Add `(*Bouncer).enableFullDuplexForUnreadClientBody(rw, req)` in `pkg/bouncer/bouncer_serve_waf.go`: return when the predicate is false, otherwise call `http.NewResponseController(rw).EnableFullDuplex()` and on error log `b.log.Debug("ServeHTTP:enableFullDuplex", "ip", ..., "error", err)`. Call it in `Bouncer.ServeHTTP` (`pkg/bouncer/bouncer.go`) right before the `b.next.ServeHTTP` that follows `serveModSec`, and only there. Verify with `go build ./...` and `go vet ./pkg/bouncer/...`
- [ ] 2.2 Add a test with `httptest.NewRecorder()` as `rw` (no full duplex support) and an AppSec-truncated body: `next` runs, gets every byte, and the `ServeHTTP:enableFullDuplex` debug line is logged. Use the existing log-capture pattern. Verify with `go test` on that package
- [ ] 2.3 Add root `zzz_servehttp_appsec_full_duplex_test.go` through `CreateConfig`, `New` and `ServeHTTP`: an HTTP/1.1 `httptest` front, the plugin, `httputil.ReverseProxy`, and a streaming echo origin that enables full duplex itself. `appsecBodyLimit` 1 MiB. `Content-Length` rows limit/2, limit, limit + 100 KiB, 3x limit; chunked rows limit + 100 KiB and 3x limit; an AppSec + ModSec (`modsecBodyLimit` 4 MiB) row at limit + 100 KiB. Assert a byte-exact echo and AppSec bytes = min(limit, size), with each row repeated so a missing call fails reliably. Name every closure parameter (`_`) and close servers through closures (Yaegi). Verify with `go test -run AppsecFullDuplex -count=3 .` green, with the call temporarily removed red at limit + 100 KiB (`Content-Length` and chunked, not committed), and with `make yaegi_test` (or `yaegi test -v .`) green
- [ ] 2.4 Update `knowledge/devdocs/core_plugin_wafhop_shared-request.md` How to use: `wafhop.ReplayHasUnreadClientBody` and the bouncer's full-duplex call before `next` (the only owner of `rw`). Present tense only. Verify by reading the packet against the code

## 3. Real e2e behind Traefik

- [ ] 3.1 Add `tests/e2e/real/config/stream-echo.py` (stdlib only: header sent at once, each request chunk echoed as read, `Content-Length` and chunked request bodies) and a `stream-echo` compose service on `python:3.12-alpine` in `tests/e2e/real/config/docker-compose.test.yml` (script mounted read-only, Traefik labels off, listed in Traefik's `depends_on`). Verify the container starts with the stack
- [ ] 3.2 Add `tests/e2e/real/config/dynamic/appsec-full-duplex.yml`: router `appsec-full-duplex` (`PathPrefix(/appsec-full-duplex)`), an AppSec-only bouncer middleware with `appsecBodyLimit: "1048576"`, `lapiEnabled: "false"`, an AppSec listener without CRS, and a file-provider service pointing at `stream-echo`. Verify Traefik loads the router (no provider error in the Traefik log)
- [ ] 3.3 Add `tests/e2e/real/appsec_full_duplex.Tests.ps1` and list it in the `modsec` domain of `PesterDomains.ps1`: POST 1 MiB + 100 KiB with `Content-Length`, and the same size chunked, both echoed back byte-exact (length and hash). Verify with `pwsh -File tests/e2e/real/Test-Integration.ps1 -HttpTimeoutSeconds 60 -SkipDockerCleanup -TestPath tests/e2e/real/appsec_full_duplex.Tests.ps1` green, then take the stack down (`docker compose -f tests/e2e/real/config/docker-compose.test.yml -p crowdsec-bouncer-e2e down -v --remove-orphans`)

## 4. Integration check

- [ ] 4.1 Run `go test ./...`, `go vet ./...`, golangci-lint if available, and `make yaegi_test`; all green
