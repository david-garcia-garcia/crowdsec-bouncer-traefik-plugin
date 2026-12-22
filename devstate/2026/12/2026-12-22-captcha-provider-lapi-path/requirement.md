# Requirement
IssueKey: 2026-12-22-captcha-provider-lapi-path

Two configuration defects, found while checking the docs against the code on master (v1.10.0-beta.2).

1. `captchaEnabled: true` with an empty `captchaProvider` passes ValidateParams (pkg/configuration/configuration.go, validateEnabledCaptchaSettings returns nil on an empty provider). Then the middleware fails to load with "invalid memory address or nil pointer dereference": captcha.Client.New (pkg/captcha/captcha.go) returns before setting c.log and newOwnerClient logs through it. Desired: validation rejects it with a clear error that names the setting, e.g. `CaptchaProvider: cannot be empty when CaptchaEnabled is true`. captchaEnabled false with an empty provider stays valid. Also make the nil logger impossible in the captcha client if that is a one-line change (set the log before the early return).
2. `lapiPath` without a trailing slash silently builds a wrong URL: crowdsecPath + "v1/decisions" makes `/lapi` call `/lapiv1/decisions` (pkg/lapi/client_decisions.go, client_stream.go, client_metrics.go). Desired: `/lapi` and `/lapi/` behave the same; normalise once, at one place, before both the connection and the session/reclaim identity read the value, so that both spellings give the same identity. Empty means `/`. Keep `alone` mode working. Do not change appsecPath unless the code shows the same defect; if it does, record it as a follow-up.

Reproduce each first. Add unit tests for: the validation error, the still-valid disabled case, the request URL for decisions, stream and metrics with both spellings, and equal identity. Tests must also hold under Yaegi (CI runs `make yaegi_test`). Update docs/configuration.md (`captchaProvider`, `lapiPath`) and any affected spec or devdoc. Do not touch the Makefile, examples or docs-site. Do not touch version.go.

## Problem
Two settings that look valid break the plugin: an enabled captcha without a provider crashes the constructor, and a `lapiPath` without a trailing slash calls a URL that does not exist.

## Current (code)
- `pkg/configuration/configuration.go` `validateCaptcha` lists `""` as an allowed provider; `validateEnabledCaptchaSettings` returns nil on an empty provider.
- `pkg/captcha/captcha.go` `Client.New` returns on an empty provider before it stores the logger; `pkg/captcha/session.go` `newOwnerClient` logs through the client.
- `pkg/lapi/client_decisions.go`, `client_stream.go`, `client_metrics.go` concatenate the path and the route.
- `pkg/lapi/client.go` `Prepare` rewrites the endpoint for `alone` and runs before `OwnershipKey` and `Open` (`plugin.go` `New`).
- `pkg/lapi/identity.go`, `session.go` hash `cfg.LapiPath` as written.
- `pkg/appsec/query.go` `newAppsecForwardRequest` uses `appsecPath` as the whole URL path, with nothing appended.
- `docs/configuration.md` `lapiPath` says the path must end with `/`.

## Desired
- `ValidateParams` rejects `captchaEnabled: true` with an empty provider and names the setting. Disabled captcha with an empty provider stays valid.
- The captcha client always holds a logger.
- `/lapi` and `/lapi/` give the same request URLs and the same identity; empty means `/`; `alone` is unchanged.

## Affected
`pkg/configuration`, `pkg/captcha`, `pkg/lapi`, `docs/configuration.md`, the matching specs and devdocs.

## Out of scope
Makefile, examples, docs-site, version.go, `appsecPath`.

## Unknowns
- Whether `appsecPath` has the same defect.
- Whether existing tests or e2e configs rely on an enabled captcha without a provider.

## Tensions
- `core_plugin_middleware_captcha-enterprise-config` accepts an empty provider when captcha is enabled; the ticket rejects it.
