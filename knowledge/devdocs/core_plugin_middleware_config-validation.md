# Config validation

## Language

**file-then-field lookup**:
Resolution of a Config secret from the matching `*File` path, then the inline field, after trim. It does not read the environment. A successful lookup that trims to empty is the empty string, not a lookup error.
_Avoid_: env lookup, Getenv

**AppsecEnabled**:
The Config field that means this router will open AppSec. Same field `New` uses for `appsec.Open`.
_Avoid_: leftover AppSec host/CA/key, `lapiMode: appsec`, CrowdsecAppsecEnabled

**CaptchaEnabled**:
The Config field that means this router will open a captcha Client. Same field `New` uses for `captcha.Open`. A set `captchaProvider` is not this field.
_Avoid_: leftover bouncerCaptcha*, leftover captchaProvider as own, implicit own from provider

**ModsecEnabled**:
The Config field that means this router will open a ModSec Client. Same field `New` uses for `modsecurity.Open`. A leftover `modsecUrl` is not this field.
_Avoid_: leftover `modSecurityUrl`, implying own from URL, AppSec enabled

**RateLimitEnabled**:
The Config field that means this router owns the rate-limit leg: it opens and publishes the rate-limit Client with its `rateLimitBuckets` and policy. Same field the rate-limit `publishedLeg` in `plugin.go` uses to prepare, open, and claim, and `ValidateParams` uses to run `validateRateLimit`. Charging is the subscribe axis (`bouncerEnabled` plus `rateLimitInstanceName`), not this field. A non-empty bucket list or a set `rateLimitRedisHost` is not this field.
_Avoid_: implying the leg from leftover `rateLimit*` settings, `lapiRedisEnabled`, reading `rateLimit*` on a subscriber

**RateLimitInstanceName**:
The name the rate-limit owner publishes under and a subscriber Watches. Empty on an owner fills to the Traefik name; empty on a subscriber means no rate limit. A leftover name with neither `bouncerEnabled` nor `rateLimitEnabled` fails (E2).
_Avoid_: filling it on a subscriber, putting it in the Client ownership key

**Owner-read captcha settings**:
The `captcha*` / `Captcha*` Config knobs `pkg/captcha` reads when `captchaEnabled` is true. Not `captchaEnabled` / `captchaInstanceName`, and not bounce-decision `Bouncer*` fields even when a value is the word `captcha`.
_Avoid_: bouncerCaptcha*, nested captcha map, bounce-decision captcha as owner-read

**Config domain prefix**:
The operator label on `configuration.Config` (Go field and JSON tag). It does not travel past the package that owns the value.
_Avoid_: nested YAML, old-key alias, repeating the prefix inside `pkg/lapi`, `pkg/appsec`, `pkg/captcha`, or `pkg/modsecurity`

**Config validation**:
The `ValidateParams` startup gate `plugin.New` runs on the config snapshot before `lapi.Prepare`.
_Avoid_: `GetVariable` as a feature-flag check

## Overview

`ValidateParams` is `New`'s constructor gate. When it fails, `New` returns a nil handler and that error and does not open LAPI. File-backed secrets go through `GetVariable`, which Stats and reads `<key>File` when that path is non-empty. Gate each `GetVariable` call behind the flag that uses that secret. Captcha site and secret keys are required whenever `captchaEnabled` is true, including `lapiMode: alone` and the default `ban` failure action. AppSec URL, key-file, and HTTPS CA run only when `AppsecEnabled` is true. ModSec URL and body limit run only when `ModsecEnabled` is true. `validateLogging` checks only the log level; it touches no file. On success it returns the trusted-IP pools it built (`TrustedIPCheckers`), which `New` hands to `bouncer.New` (`core_plugin_ip.md`).

## How to use

- Run `ValidateParams` on `&config` after the snapshot and before `lapi.Prepare`.
- The seven timeouts are `string` fields holding Go durations: `AppsecHTTPTimeout` (`2s`), `ModsecHTTPTimeout` (`10s`), `LapiHTTPTimeout` (`2s`, request-path lookups), `LapiStreamTimeout` (`60s`, background calls), `CaptchaSiteverifyHTTPTimeout` (`10s`), `AppsecBodyReadTimeout` and `ModsecBodyReadTimeout` (`30s`, `DefaultBodyReadTimeout`). The Go field name spells the YAML key Traefik matches; Traefik has no string-to-duration decode hook, so the fields stay `string`. `validateTimeouts` runs `positiveDuration` (trim, `time.ParseDuration`, `> 0`) over `timeoutFields`; an error starts with the Go field name, and a bare number fails (no unit). Legs read the parsed value through the exported `<Field>Duration(cfg)` accessors, which use the same parser. Nothing inherits; there is no disabled value. Traefik drops unknown keys without a log line, so an unknown key is ignored, not reported. Keep `AppsecUnhealthyBackOffPeriodSecs`, `LapiUnhealthyBackOffPeriodSecs`, and `ModsecUnhealthyBackOffPeriodSecs` in `requiredInt0` (`< 0` invalid, `<name>: cannot be less than 0`). `AppsecBodyLimit` is in neither map and is not range-checked: `0` or a negative value is the 10 MiB default (`configuration.EffectiveAppsecBodyLimit`, resolved in `appsec.Prepare`). `ModsecBodyLimit` is not in either map: `validateModsecURL` rejects it below 1 when ModSec is owned.
- Resolve `LapiRedisPassword` / `LapiRedisPasswordFile` only when `lapiRedisEnabled` is true.
- When Redis is off, do not Stat or read a leftover `lapiRedisPasswordFile`.
- When Redis is on, a `lapiRedisPasswordFile` that cannot be read fails validation. Accept an empty password with an empty file path.
- Do not add an enabled check inside `GetVariable`. Captcha already gates `GetVariable` behind `captchaEnabled` (`validateEnabledCaptchaSettings`).
- When `captchaEnabled` is true, reject an empty `CaptchaProvider` in `validateCaptcha` before the allowlist: `CaptchaProvider: cannot be empty when CaptchaEnabled is true`. An empty provider is valid when `captchaEnabled` is false.
- When `captchaEnabled` is true, resolve `CaptchaSiteKey` and `CaptchaSecretKey` with file-then-field lookup (`GetVariable`). Keep lookup errors. Ignore leftover owner-read `captcha*` on a subscriber.
- After a successful lookup, reject `""` for the site key. Reject an empty secret only when the provider is not `recaptcha-enterprise`. `eucaptcha` stays on the secret-required list. Site first.
- Use the same trigger as `CaptchaGateSecret`: `captchaEnabled`, not "failure action is captcha" and not a leftover provider.
- Error text: `CaptchaSiteKey: cannot be empty when CaptchaProvider is set` and the secret twin.
- When `captchaEnabled` is true, `validateEnabledCaptchaSettings` runs `CaptchaGateCookieDomainList` after the gate secret. It trims, lower-cases, de-duplicates and sorts `captchaGateCookieDomains`; nil when empty. It rejects a blank entry, no dot, a leading or trailing dot, an IP address, and whatever `http.Cookie.Valid` rejects as `Domain` (scheme, port, path, wildcard, comma, underscore, non-ASCII). Errors start with `CaptchaGateCookieDomains:`. The ownership key and the captcha Client read the same function. A subscriber ignores the list.
- When `captchaEnabled` is true, keep site, secret, and gate secret required. Do not fail `ValidateParams` because `CaptchaFilePath` is empty or `GetTemplate` fails, or because `BouncerBanFilePath` is unloadable. Empty ban path stays accepted at validation.
- The captcha owner (`captcha.Client.New` when `captchaEnabled`) logs `crowdsec captcha template unavailable` once at startup with `reason` from `configuration.TemplateUnavailableReason`: WARN for `empty` (an empty path is a choice), ERROR for `unloadable` (a set path that cannot be read or parsed is a fault). Either way it returns nil and leaves `Valid` false so captcha remediations use the existing ban path (`a=ban,r=captcha-downgrade`). Do not fail `New` on an unloadable template. Bounce-only never Opens captcha, so unused default `/captcha.html` is never read and must not emit this line.
- `bouncer.New` logs `crowdsec bouncer ban template unavailable` once with the same `reason` values and levels: WARN for an empty ban path, ERROR when the set path is not loadable. It keeps `banTemplate` nil and succeeds. Ban GET stays status with an empty body. Do not log from `bouncer.New` about `CaptchaFilePath`. Do not invent bundled default templates.
- After CAPI (alone) or LAPI (other modes), call `validateAppsecURLKeyAndTLS` only when `config.AppsecEnabled`. Do not hide that `if` only inside a LAPI wrapper — alone never calls it.
- Reuse `AppsecEnabled`. Do not re-derive from leftover AppSec fields or `lapiMode`.
- Reject `lapiMode: appsec` (E4). Gate LAPI URL/keys on `LapiEnabled`. Reject leftover instance name or secret when bounce and owner flags are both false (E2). Captcha E2 is leftover `captchaInstanceName` only; leftover owner-read `captcha*` is not a secret. Leftover `bouncerCaptcha*` never reaches `New`. ModSec E2 is leftover `modsecInstanceName` only; leftover owner-read `modsec*` is not a secret. Rate-limit E2 is leftover `rateLimitInstanceName` only; a subscriber ignores leftover owner-read `rateLimit*`.
- When `ModsecEnabled` is true, reject `modsecBodyLimit` below 1 (`ModsecBodyLimit: cannot be less than 1`; no unlimited value) and an empty or non-absolute http(s) `modsecUrl`. When the flag is false, both still pass.
- Validate `bouncerModsecFailureAction` with `validateFailureAction`, like LAPI and AppSec: empty (passthrough at runtime), `passthrough`, `ban`, or `captcha`. The old `open` / `close` values fail `New`.
- `validateGatedLegActions` runs the three failure actions and the three backoff actions (`bouncerLapiBackOffAction`, `bouncerAppsecBackOffAction`, `bouncerModsecBackOffAction`) through `validateFailureAction`, in that order. Errors name the Go field.
- Resolve an empty action per leg, never with one shared resolver: `EffectiveLapiFailureAction` and `EffectiveLapiBackOffAction` (empty → `ban`), `EffectiveAppsecFailureAction`, `EffectiveAppsecBackOffAction`, `EffectiveModsecFailureAction`, `EffectiveModsecBackOffAction`, and `EffectiveRateLimitFailureAction` (empty → `passthrough`). `New()` sets the same values explicitly.
- The only backoff knobs are `lapiUnhealthyBackOffPeriodSecs`, `appsecUnhealthyBackOffPeriodSecs`, and `modsecUnhealthyBackOffPeriodSecs`, each default 10 (negative fails, `0` disables that leg's gate). The LAPI one is read only in `live` and `none`; `stream` with a value still passes. The trip rule is fixed in `pkg/admission`; there is no ratio, threshold, or max-period knob to validate.
- When `RateLimitEnabled` is true, `validateRateLimit` checks in order: `rateLimitStore` is `redis` (anything else, `memory` included, fails as not supported in this version), a non-empty `rateLimitRedisHost`, `RateLimitRedisPassword` through `GetVariable`, `rateLimitAlgorithm` through `ratelimit.ValidateAlgorithm` (`slidingWindow`, `tokenBucket`, or empty = `slidingWindow`; error `RateLimitAlgorithm: must be …`), `rateLimitSyncRate` through `RateLimitSyncRateDuration` (a Go duration, 0 or more; `New` uses the same parser), `rateLimitFailureAction` through `validateFailureAction` (`captcha` passes without a captcha instance name: the subscribing router decides at request time), `rateLimitStatusCode` from 100 to 599, a non-empty `rateLimitBuckets`, then `ratelimit.NewBucketSet(buckets, rateLimitAlgorithm)` wrapped as `RateLimitBuckets: bucket %d: …` (compiled, then discarded; a row `algorithm` and a `burst` on a `slidingWindow` policy fail there, naming `rateLimitAlgorithm`). When it is false none of this runs: leftover settings and an unreadable `rateLimitRedisPasswordFile` pass, including on a subscriber.
- `LapiEnabled` and `CaptchaEnabled` default false. Tests and compose that Open LAPI or own captcha must set the flag true. A set `captchaProvider` does not own captcha.
- `captcha` on any of the four failure actions (LAPI, LAPI Redis, AppSec, ModSec) or the three backoff actions is legal only when this router has a captcha instance name after owner-fill (`captchaEnabled` omit fills to the Traefik name). Error text names `captcha requires a captcha instance name`.
- Accept `LapiRemediationFallback` only as `""`, `ban`, `captcha`, or `ignore` in `validateParamsRequired` (error names `LapiRemediationFallback`). Its `captcha` does not need a captcha instance name: the router-level captcha check above is for failure and backoff actions only (`core_plugin_lapi_remediation-fallback.md`).
- `validateLapiOrigins` runs first in `validateLapiWhenEnabled`, before the `alone` branch, so every LAPI owner is checked in every mode and a subscriber is not. It rejects a `lapiOrigins` word that starts with `lists:` in any case, after the comma split; the error points to `lists` for every blocklist, to `lapiScenariosContaining` for one, and to `bouncerOriginBasedDecisionRemap` as the owner of the `lists:<name>` spelling. An unknown origin is not a validation error: `lapi.New` logs it once (`core_plugin_lapi_decision-filters.md`).
- Call `httprule.NewActionSet` on `BouncerActionRules`. An omitted or empty list passes (that setting is off). A fully empty rule (path, host, headers, and cookies absent AND method any) fails `ValidateParams`; a method-only or host-only rule passes. Empty name, colon in name, duplicate name, empty/unknown/duplicate action, or `ban` mixed with other tokens fail. `!!` and a leading `!` with an empty pattern fail. Invalid RE2 fails. Error text names `BouncerActionRules`. `plugin.New` returns a nil handler and that error without opening LAPI. Do not ignore an invalid pattern. Do not fail because captcha is unusable. `ValidateParams` discards the compiled set; `bouncer.New` compiles again to store it.
- `validateAppsecHeaderNames` runs right after `validateDecisionScopeHeaders` (so after the action-rule compile in `validateParamsRequired`), only on a router that runs AppSec: `BouncerEnabled && (AppsecEnabled || AppsecInstanceName set)` (`routerRunsAppsec`, the condition `plugin.go` `subscribes` sees once `appsec.Prepare` fills an owner's empty name). It rejects a name in the `X-Crowdsec-Appsec-` namespace (`IsAppsecHeaderName`, case-insensitive prefix) in `BouncerTraceHeadersCustomName`, `BouncerForwardedHeadersCustomName`, each `BouncerDecisionScopeHeaders` header, and each `BouncerActionRules[i].Headers` key, because that router strips the namespace from every request before it reads them. Error stems: `BouncerTraceHeadersCustomName: "…" is in the X-Crowdsec-Appsec- namespace, which a router with AppSec removes from every request`, `BouncerDecisionScopeHeaders: header for "<scope>": …`, `BouncerActionRules: rule <i>: headers: …`. A router without AppSec, or with `bouncerEnabled: false`, accepts those names.
- Own-axis captcha keys are `captchaEnabled` and `captchaInstanceName`. Owner-read settings are `captcha*` / `Captcha*`.
- Keep the helper's empty-key pass and explicit-`https` CA parse. Do not fail an empty AppSec key at `ValidateParams`.
- When the knob is false, skip AppSec host, URL, key, and CA even if leftover fields are set.
- Leave `New` as `return nil, err` on `ValidateParams` failure.
- Trim `CaptchaCustomValidateBody`. Accept only `""`, `form`, and `json` (exact lowercase). Reject unknown tokens for any provider (`CaptchaCustomValidateBody: must be empty, form, or json`). Reject `json` when the provider is not `custom` (`CaptchaCustomValidateBody: json is only valid when CaptchaProvider is custom`). Built-in leftover `""` / `form` pass and are ignored.

## Pattern snippet

```go
if config.LapiRedisEnabled {
	if _, err := GetVariable(config, "LapiRedisPassword"); err != nil {
		return err
	}
}
if config.AppsecEnabled {
	if err := validateAppsecURLKeyAndTLS(config); err != nil {
		return err
	}
}
// validateModsecURL returns nil when ModsecEnabled is false.
if err := validateModsecURL(config); err != nil {
	return err
}
```

```go
if _, err := httprule.NewActionSet(config.BouncerActionRules); err != nil {
	return fmt.Errorf("BouncerActionRules: %w", err)
}
```

```go
siteKey, err := GetVariable(config, "CaptchaSiteKey")
if err != nil {
	return err
}
if siteKey == "" {
	return errors.New("CaptchaSiteKey: cannot be empty when CaptchaProvider is set")
}
```

## Key files

- `pkg/configuration/appsec_header_namespace.go` (`AppsecHeaderPrefix`, `IsAppsecHeaderName`, `validateAppsecHeaderNames`)
- `pkg/configuration/captcha_gate_cookie_domains.go` (`CaptchaGateCookieDomainList`)
- `pkg/configuration/configuration.go` (`ValidateParams`, `validateEnabledCaptchaSettings`, `validateCaptchaCredentialsAndTemplates`, `GetTemplate`, `TemplateUnavailableReason`, `GetVariable`, `validateLogging`, `validateModsecURL`, `validateFailureAction`, `validateRateLimit`, `RateLimitSyncRateDuration`)
- `pkg/ratelimit` (`NewBucketSet`)
- `pkg/httprule` (`New`, `NewActionSet`)
- `pkg/captcha/captcha.go` (`Client.New` captcha-template WARN or ERROR)
- `pkg/bouncer/bouncer.go` (`New` ban-template WARN or ERROR)
- `plugin.go` (`New` returns `nil, err` before LAPI Open; `appsec.Open` when `AppsecEnabled`; `NewWithFormat` then `ValidateParams`)

## Gotchas

- `GetVariable` Stats a non-empty `*File` path and errors on missing, directory, or unreadable. Empty file path uses the string field, including empty.
- `lapi.Prepare` resolves `LapiRedisPassword` only when `LapiRedisEnabled` is true. When Redis is off, leftover file paths stay out of the reclaim hash.
- Whitespace-only keys and an empty key file are empty after trim.
- Alone still skips LAPI URL/key/TLS after CAPI. Captcha still runs. AppSec helper runs only when `AppsecEnabled`.
- An owner (`captchaEnabled`) with default `ban` actions still needs a non-empty site key. Secret is required except when the provider is `recaptcha-enterprise`. `eucaptcha` requires the secret.
- An owner with an empty or unloadable captcha template still passes `ValidateParams` when keys and gate resolve; the captcha template line (WARN for empty, ERROR for unloadable) and `!Valid` ban fallback happen at `Client.New`. A leftover provider on a subscriber does not Open captcha.
- Default `BouncerBanFilePath` is empty, so expect one ban-template WARN at `bouncer.New` when no ban file is configured.
- Leftover invalid AppSec CA or missing key file boots when AppSec is off (live, stream, none, and alone). `lapiMode: appsec` is rejected.
- Empty AppSec key after a successful lookup still passes; `appsec.Prepare` copies the LAPI key.
- CA parse still triggers on explicit `AppsecScheme == https`, not inherit-https.
- A fully empty action rule, invalid name/action, or invalid RE2 fails `ValidateParams` with `BouncerActionRules`; do not ignore it. Empty lists pass. Leftover `bouncerAppsecBypassRules` / `bouncerLapiBypassRules` / `bouncerDecisionHeader` / `modSecurityUrl` never reach `New`.
- Enabled ModSec with an empty or relative URL, or with `modsecBodyLimit: 0`, fails. Disabled ModSec with an empty URL or a zero limit passes. `bouncerModsecFailureAction: open` (the old FailMode value) fails; `captcha` without a captcha instance name fails.
