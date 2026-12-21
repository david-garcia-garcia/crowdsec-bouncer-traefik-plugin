# Devdocs impact
change: build-trusted-ip-checkers-once

## Units
- Trusted-IP pool (Checker) construction — subsystem — `pkg/ip/checker.go`, `pkg/configuration/configuration.go` (`TrustedIPCheckers`, `NewTrustedIPCheckers`), spec `core_plugin_ip_radix-lookup`
- Config validation gate (`ValidateParams` return) — pattern — `pkg/configuration/configuration.go`, `plugin.go` `New`
- Middleware constructor wiring (`bouncer.New` signature) — subsystem — `plugin.go`, `pkg/bouncer/bouncer.go`

## Findings
- [x] stale-usage  Trusted-IP pool — `core_plugin_ip` How-to, snippet, Key files and Gotchas (build once, error names the entry once, yaegi build cost); updated in implement
- [x] stale-usage  Config validation gate — `core_plugin_middleware_config-validation` Overview names the returned `TrustedIPCheckers`; updated in implement
- [x] stale-usage  Middleware constructor wiring — `core_plugin_middleware` Pattern snippet called `bouncer.New(next, name, &config, subscriptions, log)` and How-to said `bouncer.New` takes only `bouncer.Subscriptions`; snippet now shows `trusted, err := configuration.ValidateParams(...)` passed to `bouncer.New`, How-to names `TrustedIPCheckers`

No language-gap: `TrustedIPCheckers` is a Go type named in the packets' usage, not a new domain term; the existing terms (trusted hop, trusted client, Checker) are unchanged. User docs (README, docs/) describe no reload cost or build count and keep the same keys and accepted values; nothing to change there.
