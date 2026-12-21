## Why

Traefik builds one middleware instance per router on every dynamic-config reload. Each instance builds every configured trusted-IP list twice: once in `ValidateParams` (the checker is thrown away) and again in `bouncer.New`. Building the `iplookup` trie is costly under yaegi (16.8 ms for a 955-entry list, measured 2026-12-20), so a reload with 1,400 routers spends about 47 s on trusted lists on the measuring machine. Building each list once halves that. Upstream origin: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/441 (issue https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/440). Upstream also caches checkers across routers; this change does not (recorded as debt).

A bad entry is also named twice in the validation error (`parsing CIDR trusted IPs X: iplookup: parse CIDR "X": ...`).

## What Changes

- `configuration.ValidateParams` returns the trusted-IP checkers it builds (`configuration.TrustedIPCheckers`), each list built once by `configuration.NewTrustedIPCheckers`.
- `plugin.go` passes them to `bouncer.New`, which takes a `TrustedIPCheckers` argument and builds no checker of its own.
- The validation error names a bad entry once: `<Key> must be a list of IP/CIDR: iplookup: parse CIDR "<entry>": ...`.
- Two debt notes: the `iplookup` trie build cost under yaegi (`traefik-middleware-utilities`), and a cross-router checker cache keyed by list content (upstream #441).
- No setting changes. No change to `traefik-middleware-utilities`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_ip_radix-lookup`: ADDED "Each trusted list is built once per middleware instance"; MODIFIED "Invalid trusted CIDR fails construction" (the error names the entry once).

## Impact

- Code: `pkg/configuration/configuration.go`, `pkg/bouncer/bouncer.go`, `pkg/ip/checker.go`, `plugin.go`.
- Tests: `pkg/configuration`, `pkg/bouncer`, `pkg/ip`; every `ValidateParams` and `bouncer.New` test call migrates to the new signatures.
- Knowledge: `knowledge/devdocs/core_plugin_ip.md`; two notes under `knowledge/debt/`.
- Operators: faster config reloads with trusted lists; a clearer error for a bad entry. Not breaking: no config key or behaviour changes.
