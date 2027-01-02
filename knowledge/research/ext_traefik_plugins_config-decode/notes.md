# Plugin config decode

Traefik Yaegi middleware `createConfig` mapstructure-decodes the named middleware’s config map into the pointer `CreateConfig` returned. Unused keys do not fail that decode. `New` never sees a leftover key after the matching struct field is gone.

## Decoder settings

`createConfig` calls `CreateConfig` with no arguments. An empty config map returns that pointer unchanged. A non-empty map builds:

```go
cfg := &mapstructure.DecoderConfig{
	DecodeHook:       mapstructure.StringToSliceHookFunc(","),
	WeaklyTypedInput: true,
	Result:           vConfig.Interface(),
}
```

`ErrorUnused` is not set. Decode failure wraps as `failed to decode configuration`.

Owner: `github.com/traefik/traefik@faa1eb590646aed94e561e24a59be0c47353ae95:pkg/plugins/middlewareyaegi.go` (`createConfig`). Tag `v3.7.11`. Extract: `.sources/middlewareyaegi.go.md`.

This repo’s real-stack e2e pins `traefik:v3.7.11`. Owner: `openspec/specs/build_e2e_pester_crowdsec-stack/spec.md`.

## Unused keys are dropped

mapstructure: unmapped source keys are silently ignored unless `ErrorUnused` is true. The zero value is false. Owner: `github.com/mitchellh/mapstructure@v1.4.1:mapstructure.go` (package comment “Remainder Values”; `DecoderConfig.ErrorUnused`). Extract: `.sources/mapstructure.go.md`.

Traefik v3.7.11 imports `github.com/mitchellh/mapstructure v1.5.1-0.20231216201459-8508981c8b6c`. Owner: `github.com/traefik/traefik@faa1eb590646aed94e561e24a59be0c47353ae95:go.mod`. Extract: `.sources/go.mod.md`.

So a YAML or Docker label that still sets `banHtmlFilePath` / `captchaHtmlFilePath` (or the HTML-cased twins `banHTMLFilePath` / `captchaHTMLFilePath`) after those fields are deleted does not fail plugin construct. The values never reach `New`. `CreateConfig` defaults stay: this plugin’s `BanFilePath` `""`, `CaptchaFilePath` `/captcha.html`.

## Key match is the field name

Traefik does not set `TagName`. mapstructure then matches the field name, case-insensitive, not the `json` tag string as a separate spelling. `captchaHTMLFilePath` and `captchaHtmlFilePath` both map to `CaptchaHTMLFilePath`. Neither maps to `CaptchaFilePath` (`captchahtmlfilepath` ≠ `captchafilepath`). Same for ban: `banHTMLFilePath` / `banHtmlFilePath` ≠ `BanFilePath`.

Owner: mapstructure default match plus Traefik `DecoderConfig` above. This plugin’s current tags: `this-repo` `pkg/configuration/configuration.go` (`BanFilePath` `json:"banFilePath,omitempty"`, `CaptchaFilePath` `json:"captchaFilePath,omitempty"`). The removed HTML-path fields no longer exist on Config.

## Same decoder on v3.7.19

Traefik v3.7.19 `createConfig` is unchanged: same `DecoderConfig`, no `ErrorUnused`, no `TagName`. Owner: `github.com/traefik/traefik@v3.7.19:pkg/plugins/middlewareyaegi.go` (`createConfig`), read through the GitHub contents API on 2026-12-21.

Measured on `traefik:v3.7.19` (Docker, this plugin as a local plugin, file provider, a throwaway local probe): a bouncer middleware with an extra key `appsecHttpTimeoutMilliseconds: 2` builds, its router serves, and Traefik logs nothing about the key (the key appears only in the DEBUG `Configuration received` dump). A bouncer middleware with a known key failing `ValidateParams` (`lapiHttpTimeoutSeconds: 0`) logs `ERR ... router.go ... error="LapiHTTPTimeoutSeconds: cannot be less than 1"` and its router answers 404. File-provider scalar values reach the plugin as strings (`"lapiHttpTimeoutSeconds":"0"` in that dump).

## A bouncer key with no field, on v3.8.3

Measured on Traefik v3.8.3 (the release binary for Windows, this plugin as a local plugin, file provider, log level DEBUG), on Yaegi v1 and on Yaegi v2 (`experimental.defaultRuntimeVersion: v2`), on 2027-01-01. Three bouncer middlewares set the key `bouncerRemediationHeadersLegStates`, which has no field on `Config`:

| Middleware | Starts | Lines that name the key | Verdict header of a request that passes |
| --- | --- | --- | --- |
| key `false`, `bouncerRemediationHeadersCustomName` set | Yes, HTTP 200 | None but the DEBUG `Configuration received` dump | `a=pass,l=off,rl=off,as=off,ms=ok` |
| key `true`, header name set | Yes, HTTP 200 | The same | The same |
| key `false`, no header name | Yes, HTTP 200 | The same | None |

The value of the key has no effect. Not run in the `traefik:v3.8.3` Docker image.

## Collecting leftover keys

mapstructure moves every key that matches no field into a `map[string]interface{}` field tagged `mapstructure:",remain"` (package comment "Remainder Values"). Traefik's decoder honours it for an interpreted Yaegi struct: measured on `traefik:v3.7.19` with a throwaway probe plugin whose Config had `Unknown map[string]interface{} \`json:"-" mapstructure:",remain"\``. Given `appsecHttpTimeoutSeconds: 2` (not a field of the probe), `New` saw `Unknown = {appsecHttpTimeoutSeconds: ...}` with the key spelled as configured, returned an error naming it, and Traefik logged `ERR ... error="remainprobe: unknown config keys [appsecHttpTimeoutSeconds]"` and answered 404 on that router. A probe middleware with only known keys left the map empty and served. This plugin already relies on mapstructure tags under Yaegi (`mapstructure:",squash"` in `pkg/httprule/action.go`).
