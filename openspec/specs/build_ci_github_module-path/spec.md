## Purpose

Makes GitHub Actions Main check out this plugin at its Go module path so the import path is the same on forks as on the upstream repository.

## Requirements

### Requirement: Checkout path matches the Go module path
The Main GitHub Actions workflow SHALL check out the repository under `go/src/` at the path equal to the module path in `go.mod` (`github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin`), not `github.com/${{ github.repository }}`. Main SHALL install the Yaegi v2 command of the Traefik version the end-to-end tests run, so the `TestYaegi_` tests run instead of being skipped.

#### Scenario: Yaegi tests run in Main
- **WHEN** Main runs `make test`
- **THEN** the `TestYaegi_` tests interpret in-tree packages with Yaegi v2
