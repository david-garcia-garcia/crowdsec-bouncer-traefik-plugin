# Widget

## Language

**Widget**:
The challenge-page pairing stored at captcha construction (script URL, class, token field, action, boot script, retry-after-reject).
_Avoid_: provider name on the request path, operator-supplied boot string

**Verifier**:
The stored `Pass` implementation that classifies a posted solver token. Not named on `ServeHTTP` or `Validate`.
_Avoid_: provider switch in `ServeHTTP`

**Outcome**:
How `Validate` classifies a challenge request: `None`, `Pass`, or `Reject`. Error is the error return.
_Avoid_: `(bool, error)` as the `Validate` result, `(None, err)`

## Overview

`Client.New` is the only provider and key-type switch. It stores one Widget and one Verifier. `ServeHTTP` and `Validate` read those fields only. Siteverify encoding stays on `core_plugin_middleware_captcha-siteverify`. Assessments stay on `core_plugin_middleware_captcha-assessments`. Eucaptcha verify stays on `core_plugin_middleware_captcha-eucaptcha-verify`. Gate mint stays on `core_plugin_middleware_captcha-gate`.

## How to use

- Pair widget and verifier in `New`. Do not mention a provider name or key type in `ServeHTTP` or `Validate`.
- `ServeHTTP` takes `clientrequest.Request`, this router's header name, plus the caller-formatted challenge-page and solved values. Do not hard-code `captcha` or `solved-captcha`. Do not import plugin origins or the closed reason table.
- `Validate` returns `(Outcome, error)`. Non-POST or empty token is `None` (no `Pass` call). Verifier true is `Pass`. Verifier false with no error is `Reject`. Transport or undecodable provider body is the error return.
- `Validate` takes `clientrequest.Request` and calls `Pass(token, req.IPAddrString(), req.UserAgent())`. Siteverify and assessments ignore `userAgent`. Do not put User-Agent on the inbound request.
- `Verifier.Pass` stays `(bool, error)` as the return.
- Eucaptcha: script `https://cdn.eu-captcha.eu/verify.js`, class `eu-captcha`, field `eu-captcha-response`, retry true. Pair the eucaptcha verifier. Do not put `eucaptcha` in `infoProviders`. Verify HTTP stays on `core_plugin_middleware_captcha-eucaptcha-verify`.
- On `Pass`: mint `crowdsec_captcha_gate`, write the caller-supplied solved header value (`a=captcha,r=solved`) when configured, set `Cache-Control: no-cache, no-store`, 302 to the request URL.
- On `None` or error: set `Cache-Control: no-cache, no-store` next to `Content-Type` before `WriteHeader(200)`, write the caller-supplied challenge-page header value when configured, then render the challenge with the stored boot script.
- On `Reject` with `RetryAfterReject`: same 200 headers (including the caller-supplied challenge-page value) and render with boot. On `Reject` without retry: same 200 headers, render, omit boot.
- Enterprise checkbox: `enterprise.js` with no `render=`, class `g-recaptcha`, field `g-recaptcha-response`, retry true.
- Enterprise score: `enterprise.js?render={siteKey}`, no checkbox class, same token field, retry false. Boot is fixed Go text (`grecaptcha.enterprise.ready` then `execute`, write the token, submit). Do not take boot from config.
- Stock `captcha.html` stays one file. Template map keeps `SiteKey`, `FrontendJS`, `FrontendKey`, `ChallengeURL` and adds `BootScript`, `Action`, `DrawCheckbox` (non-empty when the checkbox div should render).
- Emit challenge marker `<input type="hidden" name="crowdsec_captcha_challenge" value="v1">` inside the POST form on every shipped challenge page: stock `captcha.html`, `examples/captcha/captcha.html`, `examples/custom-captcha/captcha.html`, `tests/e2e/real/config/captcha-dummy.html`, `tests/e2e/mock/scenarios/captcha/captcha.html`, `tests/e2e/mock/scenarios/captcha-ban-origins/captcha.html`. Do not take that name or value from Config. First-solve still reads `TokenField`.

## Pattern snippet

```go
if outcome == Reject && !c.widget.RetryAfterReject {
	bootScript = ""
}
rw.Header().Set("Content-Type", c.templateContentType)
rw.Header().Set("Cache-Control", "no-cache, no-store")
rw.WriteHeader(http.StatusOK)
```

## Key files

- `pkg/captcha/widget.go`
- `pkg/captcha/outcome.go`
- `pkg/captcha/verifier.go`
- `pkg/captcha/enterprise.go`
- `pkg/captcha/eucaptcha.go`
- `pkg/captcha/captcha.go` (`New`, `ServeHTTP`, `Validate`)
- `captcha.html`
- `examples/captcha/captcha.html`
- `examples/custom-captcha/captcha.html`
- `tests/e2e/real/config/captcha-dummy.html`
- `tests/e2e/mock/scenarios/captcha/captcha.html`
- `tests/e2e/mock/scenarios/captcha-ban-origins/captcha.html`

## Gotchas

- Challenge HTML at 200, the Pass 302, and `WriteSolvedRedirect` use exactly `no-cache, no-store`. Do not add `private`, `max-age`, or `Pragma`. Ban-page Cache-Control lives on `core_plugin_middleware_ban-page`.
- A replaced checkbox template that omits `BootScript`, `Action`, and `DrawCheckbox` works when `FrontendJS` is `enterprise.js`. Score needs `BootScript`.
- A replaced template that omits challenge marker `crowdsec_captcha_challenge=v1` still first-solves; its second submit is forwarded. `New` logs one WARN `crowdsec captcha template missing challenge marker` when the loaded template source does not contain `crowdsec_captcha_challenge`; Valid stays true.
- Both enterprise key types keep field name `g-recaptcha-response`.
- Omit-boot after score reject is a product choice so the page does not auto-`execute` again.
- Eucaptcha TokenField is `eu-captcha-response`. Stock `captcha.html` does not hardcode that input; `verify.js` injects it.
