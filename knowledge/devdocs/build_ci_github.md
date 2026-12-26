# GitHub Actions GOPATH

## Overview

Main and race GitHub Actions jobs check out this repo at `go/src/` plus the Go module path so `go test` and the Yaegi tests resolve the same import as `go.mod`. Identity owner: `core_plugin_middleware_local-plugin.md`. Specs: `build_ci_github_module-path`, `build_ci_github_race-detector`.

## How to use

- Check out at `go/src/github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin`.
- Set `defaults.run.working-directory` to that path.
- Install the Yaegi v2 command (`github.com/traefik/yaegi/v2/cmd/yaegi`) at the version Traefik bundles. It has no `test` command: `pkg/yaegitest` runs programs through it, and the end-to-end suites load the whole plugin.
- Do not check out at `github.com/${{ github.repository }}`.
- Keep the race job on the same path. Do not race the module-root package.

## Pattern snippet

```yaml
defaults:
  run:
    working-directory: ${{ github.workspace }}/go/src/github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin
steps:
  - uses: actions/checkout@v7
    with:
      path: go/src/github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin
```

## Key files

- `.github/workflows/main.yml`
- `go.mod`

## Gotchas

- Yaegi loads `pkg/` from `GOPATH/src/<Go module path>`. A checkout that follows `github.repository` instead of `go.mod` fails with “unable to find source related to” on a fork.
