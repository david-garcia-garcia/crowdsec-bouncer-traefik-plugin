# Tasks

- [x] 1. `pkg/configuration`: four settings, defaults, validation. Verify: `go test ./pkg/configuration`.
- [x] 2. `pkg/appsec`, `pkg/lapi`, `pkg/modsecurity`: cap and kept connections from the setting, on the ownership key. Verify: the burst tests; mutation: remove the cap or keep fewer, they fail.
- [x] 3. `pkg/ratelimit`, `plugin.go`: Redis pool from the setting. Verify: `go test ./pkg/ratelimit`.
- [x] 4. Docs, specs and devdocs. Verify: `go test ./tests/docs`, docs site build.
