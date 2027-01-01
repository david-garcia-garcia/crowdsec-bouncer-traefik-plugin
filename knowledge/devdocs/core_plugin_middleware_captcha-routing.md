# Captcha request routing

## Language

**Captcha request routing**:
The captcha-kind path of `handleRemediationServeHTTP`: unsubscribed WARN-then-ban, then published-client load, then after the gate cookie custom-resource passthrough, solved-form redirect, origin, or challenge.
_Avoid_: captcha gate cookie, `{ip}_captcha`, prefix bypass

**Unsubscribed captcha**:
A captcha-kind remediation on a Bouncer that never subscribed to captcha (`Subscriptions.Captcha` false: bounce on, empty `CaptchaInstanceName`).
_Avoid_: subscribed-unpublished, `!Valid`

**Challenge marker**:
Hidden field `crowdsec_captcha_challenge` with value `v1` that `HasChallengeMarker` reads after Check is true. Owned by `pkg/captcha`, not Config and not `gatePayloadVersion`.
_Avoid_: TokenField as the challenge marker, gate cookie version, a Traefik key

**Solved-form POST**:
A POST whose challenge marker `crowdsec_captcha_challenge` equals `v1` in a body of at most `captchaFormMaxBytes` (64KiB), read by `HasChallengeMarker`. Not a GET with a query token, and not an over-cap upload that happens to contain the field name.
_Avoid_: ordinary POST, query-only token, first-solve Validate, TokenField as the challenge marker

**First-verify reader**:
`readFieldFromRequest`, used only by `Validate` on a request the plugin answers itself. It may `ParseForm` and truncate at 1MiB because that request is never forwarded.
_Avoid_: calling it from routing, sharing it with `HasChallengeMarker`

**Custom challenge resource**:
A same-origin browser widget path stored from `CaptchaCustomJsURL` and optional `captchaCustomChallengeUrl` on a custom provider. Matched exact path only.
_Avoid_: `CaptchaCustomValidateURL`, prefix match, built-in CDN URL

**captchaCustomChallengeUrl**:
Optional Config field naming a second browser widget path, and the source of template `ChallengeURL`. Empty means the JsURL path only. Not a required custom field.
_Avoid_: `CaptchaCustomValidateURL`, the bundled default `captcha.html`

## Overview

`handleRemediationServeHTTP` sends captcha kind to `handleCaptchaKindServeHTTP` (WARN-and-ban when this router never subscribed). `serveAppsecCaptchaGate` is the AppSec entry to the same handler (`core_plugin_appsec.md`): an AppSec `captcha` verdict, or a challenge-marker POST AppSec let through. The rate-limit step (`serveRateLimit`) is the third entry: a `captcha` bucket's challenge, a challenge-form POST its gate answers, and the failure action `captcha` (`core_plugin_ratelimit.md`). `captchaUnlessBypassed` is the entry for the LAPI failure action `captcha` and for every backoff action `captcha` (`core_plugin_middleware.md`). A subscribed, usable client then routes after cookie grace and first-solve 302. A widget asset or a cleared gate returns false and does not call next. A request a `bypassCaptcha` action rule matched never reaches this handler: its callers ask `bypassesCaptcha` first and return false (`core_plugin_middleware_action-rules.md`). Cookie mint stays on `core_plugin_middleware_captcha-gate`.

## How to use

- When kind is captcha and the route does not subscribe to captcha (`Subscriptions.Captcha` false), WARN `crowdsec bouncer captcha unsubscribed` with `leg` `captcha` and `instanceName` (empty when unsubscribed), then ban with `headerReason` `captcha-downgrade` (`a=ban,r=captcha-downgrade` when the remediation header is set). Do not emit `ip`. Do not call `GetRemoteIP`. Emit on every remediating request.
- Do not WARN when subscribed. Empty or `!Valid` still ban without this stem (`headerReason` `captcha-downgrade`).
- Load the published captcha Client. Empty or `!Valid` remediates as ban with `headerReason` `captcha-downgrade`. Do not construct a local client on the request path or in bounce-only `New`.
- The caller passes the challenge-page header reason and the downgrade ban template reason: `handleRemediationServeHTTP` passes `headerReasonFromOrigin(origin)` and `LAPI`; `serveAppsecCaptchaGate` passes `appsec` and `APPSEC`; the rate-limit step passes `ratelimit` (`ratelimit-failure` for the failure action) and `RATE_LIMIT` (`configuration.ReasonRateLimit`); `captchaUnlessBypassed` passes its caller's values: `lapi-failure` or `stream-unhealthy` with `LAPI` for the LAPI failure action, `<leg>-backoff` with `LAPI`, `APPSEC`, or `MODSEC` for a backoff action. Do not derive the AppSec reason from origin `appsec` (that maps to `lapi`).
- The rate-limit step calls `handleCaptchaKindServeHTTP` only with a usable captcha (`usableCaptcha()` non-nil). Without one it writes its own answer (`ratelimit` for a bucket, `a=ban,r=captcha-downgrade` for the failure action) and logs through `logRateLimitCaptchaDowngrade`, so it never reaches the per-request WARN `crowdsec bouncer captcha unsubscribed`. Keep that order on a new rate-limit captcha path.
- Pass this router's `remediationCustomHeader` and the already-formatted challenge-page and solved values into `ServeHTTP(rw, req, …)`. Pass the header name and the solved value into `WriteFormRedirect`. Both values carry the leg states (`core_plugin_middleware.md`). Do not store the header on Client.
- Sequence a loaded Valid client as: custom-resource path returns false → Check-true form POST 302 → other Check-true requests return false → `captcha.ServeHTTP` (HEAD included). Else ban. Do not call AppSec or next from this handler.
- HEAD under a subscribed, usable captcha remediation gets the challenge page, never the ban page. That is ratified; do not "fix" it back to ban. A HEAD on a custom-resource path still reaches origin.
- Detect a challenge-marker POST with `HasChallengeMarker`. It is a reader of its own, not `readFieldFromRequest`: routing may still forward the request, so it caps at 64KiB, reads urlencoded and multipart, reads a body with no usable Content-Type as urlencoded, answers from `PostForm` when the form was already parsed, and restores `Body` plus `ContentLength` when it answers no. After Check is true, look up challenge marker `crowdsec_captcha_challenge=v1`. Do not treat `widget.TokenField` as the challenge marker. Do not require `widget.TokenField` to be set. Keep the two callers apart.
- After Check, call `WriteFormRedirect`: `302 Found` to `sameOriginLocation(req)`, set the remediation header to the caller's value (`a=captcha,r=solved`) when configured. `redirectLeftoverCaptchaForm` calls it with `a=captcha,r=unchecked` for a form on a router that observes. Do not remint the gate cookie. Do not call siteverify.
- Match custom assets with `IsCustomResourceRequest`. `configuration.CustomCaptchaResourcePath` is the one owner of which configured value names a browser path; `Client.New` calls it for `CaptchaCustomJsURL` and optional `captchaCustomChallengeUrl` (custom provider only) and compares the stored paths to `req.URL.Path`. Ignore host and query. Never `CaptchaCustomValidateURL`. Never a prefix.
- Render the endpoint through template `ChallengeURL` (execute map sibling of `FrontendJS`). Captcha templates use `{{` / `}}`, unlike the ban template's `[[` / `]]`. Wire it in `examples/custom-captcha`, not in the bundled default `captcha.html`.
- Past-captcha is `Check(req)` only: the HMAC gate cookie, or the IP pass with `captchaGateMode: ip` (`core_plugin_middleware_captcha-gate.md`). Do not read or write grace keys in the LAPI decision cache.
- A widget asset and a cleared gate return false. The caller continues, so AppSec still runs in `serveAppSec` and then `next`. The challenge page, a solved-form redirect, and a downgrade ban return true. Ban never returns false.
- Build the `Location` of a captcha redirect only with `sameOriginLocation` (`pkg/captcha/captcha.go`): `OriginFormURI()` with its leading slashes reduced to one. The first-solve 302 uses it too. Do not write `req.URL.String()` there: `//host/x` and an absolute-form target name another host.

## Key files

- `pkg/bouncer/bouncer.go`
- `pkg/bouncer/bouncer_serve_captcha.go`
- `pkg/bouncer/bouncer_serve_appsec.go`
- `pkg/bouncer/bouncer_serve_appsec_verdict.go`
- `pkg/bouncer/remediation_header.go`
- `pkg/captcha/captcha.go`
- `pkg/captcha/form.go`
- `pkg/configuration/configuration.go`

## Gotchas

- Unsubscribed captcha WARN is router subscription, not identity. Do not add `ip`. An AppSec `captcha` verdict on a router without captcha is captcha kind too, so it WARNs and downgrades like any other source.
- Built-in provider CDN URLs are not a match set, and their `ChallengeURL` renders empty.
- Empty `captchaCustomChallengeUrl` keeps JsURL-path only; it is not a required custom field. A non-empty custom-provider value that names no absolute path is rejected by `validateEnabledCaptchaSettings` — that is master's owner, not a rival `validateConfiguredCaptcha`.
- A challenge marker hidden inside an over-cap POST is deliberately missed; keeping the upload body intact for origin matters more.
- Yaegi v0.16: do not put `atomic.Pointer[T]` on a struct consumed from another package.
