# Tasks

## 1. Build once

- [x] 1.1 `pkg/configuration/configuration.go`: add `TrustedIPCheckers{ForwardedHeaders, Client *ip.Checker}`, `NewTrustedIPCheckers(config, log)` (one build per list through the package-level `newChecker = ip.NewChecker`, error `<Key> must be a list of IP/CIDR: %w`), and make `ValidateParams` return `(TrustedIPCheckers, error)`; drop `validateParamsIPs`. Verify: `go build ./...`.
- [x] 1.2 `pkg/bouncer/bouncer.go` `New`: take `trusted configuration.TrustedIPCheckers` after `config`; use its checkers; remove both `ip.NewChecker` calls. `plugin.go`: keep the checkers from `ValidateParams` and pass them. Verify: `go build ./...`.
- [x] 1.3 `pkg/ip/checker.go` `NewChecker`: wrap without repeating the entry (keep only the wrapped `*net.ParseError`, which already names it). Verify: `go build ./...`.

## 2. Migrate callers

- [x] 2.1 Every `ValidateParams` test call in `pkg/configuration` takes the new return; every `bouncer.New` test call in `pkg/bouncer` (yaegi binding test included) passes checkers built from its config. Verify: `go vet ./pkg/configuration/ ./pkg/bouncer/`.

## 3. Tests

- [x] 3.1 `pkg/configuration`: `ValidateParams` with both lists set builds each list once (counting `newChecker`) and returns the built checkers; both lists empty still return non-nil empty checkers; a bad forwarded-headers entry names the key and the entry exactly once. Verify: `go test ./pkg/configuration/`; mutation: call `newChecker` twice for one list, the count test fails; restore the entry in the `NewChecker` wrap, the once test fails.
- [x] 3.2 `pkg/bouncer`: `New` stores the given checker pointers in `trustedHops` and `trustedClients`. Verify: `go test ./pkg/bouncer/`; mutation: rebuild a checker in `New`, the identity test fails.
- [x] 3.3 `pkg/ip`: invalid `/33` error names the entry once. Verify: `go test ./pkg/ip/`.
- [x] 3.4 Root package compiles and its tests pass; yaegi recipe once (`yaegi test -v .`) since `plugin.go` changed. Verify: `go test .`, yaegi green.

## 4. Knowledge

- [x] 4.1 `knowledge/debt/2026-12-21-iplookup-trie-build-under-yaegi.md` and `knowledge/debt/2026-12-21-cross-router-trusted-ip-checker-cache.md` with the owner spec's measurements; rows in the run's `issues.md`. Verify: both files follow the existing debt shape.
- [x] 4.2 `knowledge/devdocs/core_plugin_ip.md` and `knowledge/devdocs/core_plugin_middleware_config-validation.md`: the pools are built once in validate and handed to `bouncer.New`. Present tense. Verify: the "constructs a Checker and discards it" line is gone.

## 5. Checks

- [x] 5.1 `go vet` and golangci-lint on touched packages and files. Verify: clean.
