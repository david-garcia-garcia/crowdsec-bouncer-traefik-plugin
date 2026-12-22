## Why

Two settings that look valid break the plugin. `captchaEnabled: true` without a `captchaProvider` passes `ValidateParams`, and the constructor then fails with `invalid memory address or nil pointer dereference`, which names no setting. `lapiPath: /lapi`, without the trailing slash, makes the plugin call `/lapiv1/decisions`, so every LAPI request misses the API and nothing says why.

## What Changes

- `ValidateParams` rejects an enabled captcha with an empty provider: `CaptchaProvider: cannot be empty when CaptchaEnabled is true`. A disabled captcha with an empty provider stays valid.
- The captcha client stores its logger before anything else, so a client without a provider cannot dereference a nil logger.
- `lapi.Prepare` appends the missing trailing slash to `lapiPath`; empty becomes `/`. The request URLs, the DecisionStore identity, and the reclaim key all read the normalised value, so `/lapi` and `/lapi/` are one LAPI address. `alone` keeps the CAPI root.
- `docs/configuration.md` describes both settings that way.

Out of scope: `appsecPath` (the plugin appends nothing to it), the Makefile, examples, docs-site, and version.go.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_middleware_config-validation`: ADDED requirement for the provider of an enabled captcha.
- `core_plugin_middleware_captcha-enterprise-config`: MODIFIED provider allowlist; empty is not an accepted provider.
- `core_plugin_lapi_connection`: ADDED requirement for the `lapiPath` trailing slash.

## Impact

- Code: `pkg/configuration/configuration.go`, `pkg/captcha/captcha.go`, `pkg/lapi/client.go`.
- Tests: `zzz_lapi_path_test.go` (root, also runs under Yaegi), `pkg/lapi`, `pkg/captcha`, `pkg/configuration`.
- Operators: a config with a `lapiPath` that already ends with `/` keeps its reclaim key and its Redis key prefix.
