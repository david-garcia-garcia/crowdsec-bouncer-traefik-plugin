# Test the plugin under the yaegi v2 runtime or document v1-only support

IssueKey: 2026-12-21-traefik-yaegi-versions
Size: large
Action: note

## Why this follow-up
Traefik v3.8 bundles two Yaegi interpreters: `github.com/traefik/yaegi v0.16.3` (v1) and `github.com/traefik/yaegi/v2` (v2.0.0 in v3.8.0 and v3.8.1, v2.0.2 in v3.8.2 and v3.8.3). A Yaegi plugin runs on v1 unless its manifest sets `runtimeVersion: v2`, or the operator sets the static option `experimental.defaultRuntimeVersion: v2`, which applies to every Yaegi plugin whose manifest sets no `runtimeVersion`. This plugin's `.traefik.yml` sets none. CI runs `yaegi test` with v0.16.3 only, and both e2e suites run Traefik with the default v1 runtime, so nothing shows whether the plugin loads and behaves under v2.

## Why it was not taken
The change that moved CI to yaegi v0.16.3 and the e2e suites to Traefik v3.8.3 kept its scope to the v1 runtime Traefik uses by default.

## Risks
An operator who sets `experimental.defaultRuntimeVersion: v2` runs the plugin on an interpreter it is not tested on. Several devdocs and specs carry v1-specific workarounds (the shared `select` case list, no `atomic.Bool` / `atomic.Int64` struct fields, no generics named through a package qualifier); v2 may not need them, or may fail elsewhere. Traefik's plugin `settings.mounts` option (static configuration, `experimental.plugins.<name>.settings`) is described as "the only directories the plugin can reach by path" for Yaegi v2 plugins, which matters for the files this plugin reads (ban and captcha templates, key and password files, TLS material).

## Context
Two ways to close it: add a CI job that runs `yaegi test` with yaegi v2 plus a mock e2e run with `experimental.defaultRuntimeVersion: v2` (and fix what fails), or state in README and `docs/` that the plugin supports the v1 runtime only. Traefik v3.8.3 sources: `pkg/plugins/types.go` (`Manifest.RuntimeVersion`, `Settings.Mounts`), `pkg/config/static/experimental.go` (`defaultRuntimeVersion`, default `v1`), `go.mod`. In this repository: `.traefik.yml`, `.github/workflows/main.yml` (`YAEGI_VERSION`), `tests/e2e/mock/lib/traefik.yml`, `tests/e2e/real/config/docker-compose.test.yml`.
