# Explore

## Concepts

- `configuration.validateCaptcha` (`pkg/configuration/configuration.go`): provider allowlist when `captchaEnabled`; the list contains `""`. `validateEnabledCaptchaSettings` then returns nil on an empty provider, before any key check.
- `captcha.Client.New` (`pkg/captcha/captcha.go`): returns on an empty provider before `c.log = log`. `newOwnerClient` (`pkg/captcha/session.go`), its only production caller, logs `crowdsec captcha instance started` through `client.log`.
- `lapi.Prepare` (`pkg/lapi/client.go`): resolves LAPI routing on the constructor's copy of the config. `plugin.go` `New` calls it once, before `lapi.Open`, `lapi.OwnershipKey`, and `lapi.New`. In `alone` it sets the path to `/`.
- Readers of `cfg.LapiPath` after `Prepare`: `lapi.New` (the Client and, through it, `MetricsReporter`), `identityFrom`, `ownershipFrom` (`identity.go`), `sessionFrom` (`session.go`). Three URL builders append a route to it: `client_decisions.go`, `client_stream.go`, `client_metrics.go`. Roots searched: `plugin.go`, `pkg/`.
- The CAPI login URL (`client_http.go` `getToken`) does not use the path.
- `appsec.newAppsecForwardRequest` (`pkg/appsec/query.go`) uses `appsecPath` as the complete path and appends nothing, so it does not have this defect.
- Every compose, e2e, and example file that sets `captchaEnabled` also sets `captchaProvider` (searched `tests`, `examples`, `docker-compose*.yml`).
- Reproduce, captcha: `New` with `CreateConfig()` plus `CaptchaEnabled = true` returns `reclaim: create "captcha:owner:...": panic: runtime error: invalid memory address or nil pointer dereference`.
- Reproduce, path: with `lapiPath` `/lapi`, a mock LAPI receives `/lapiv1/decisions/stream` and `/lapiv1/usage-metrics`; `/lapi/` gives `/lapi/v1/...`. The two spellings hash to different reclaim keys.
- Outside facts: none; in-tree.

## Decisions

- Reject the empty provider in `validateCaptcha`, next to the allowlist, and drop `""` from the list. `validateEnabledCaptchaSettings` then needs no empty-provider branch.
- Store the logger first in `captcha.Client.New`.
- Normalise `LapiPath` in `lapi.Prepare`: append `/` when it is missing. Empty becomes `/`.
- Rejected: joining with `url.JoinPath` at the three URL builders. The identity would still differ between spellings.
- Rejected: rejecting a path without the slash in `ValidateParams`. The value is unambiguous.
- Rejected: normalising inside `ValidateParams`. It validates and does not rewrite the config; `Prepare` already owns the path in `alone`.
- Live contract: `core_plugin_middleware_config-validation`, `core_plugin_middleware_captcha-enterprise-config`, `core_plugin_lapi_reclaim-key`.

## Open questions

- Q: Does another owner already normalise the LAPI address, so the path is not computed twice?
  Rank: additive asked — one assignment in `Prepare`; `## Desired` asks for one normalisation point
  Decision: resolved — `lapi.Prepare` owns the LAPI address and runs before every reader; no other code changes the path.
  By: explore
- Q: Does an enabled captcha without a provider work for anyone today, so that rejecting it breaks a running config?
  Rank: bounded asked — one validation function, 0 configs in `tests` and `examples` without a provider; `## Desired` names the rejection
  Decision: resolved — no; the middleware does not load today either, it fails with the nil pointer error.
  By: explore
- Q: Is a missing leading slash (`lapi/`) normalised as well?
  Rank: additive incidental — not in the requirement
  Decision: assumed — no; Go's URL type adds the leading slash to the request, so the URL is right. Only the reclaim key differs between `lapi/` and `/lapi/`.
  By: explore
- Q: Does `appsecPath` need the same change?
  Rank: additive incidental — the requirement asks only to check
  Decision: resolved — no; the plugin appends nothing to it, so there is no follow-up.
  By: explore
