# Proposal

## Why

A captcha decision, by IP for example, applies to every host behind the plugin, but the gate cookie is returned only to the host where the captcha was solved. The visitor solves one captcha per subdomain, and a page on `app.example.com` that calls `api.example.com` with `fetch` gets a challenge page it cannot solve.

Prior art: [AWS WAF token domain lists](https://docs.aws.amazon.com/waf/latest/developerguide/waf-tokens-domains.html). No upstream issue or PR asks for this.

## What Changes

- New optional list setting `captchaGateCookieDomains`, default empty, on the middleware with `captchaEnabled: true`. With an empty list the gate cookie is host-only, as it is today.
- When a captcha is solved, the gate cookie gets `Domain` set to the shortest listed domain that covers the request host. Without a match it is host-only.
- A request passes when any of its first 10 cookies named `crowdsec_captcha_gate` is valid. Today only the first one is read, so an older invalid cookie can hide a valid one. This applies with an empty list too.
- A malformed entry stops the middleware at startup with an error that names the setting.
- The list is part of the captcha instance identity. An empty list keeps the present identity.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_middleware_captcha-gate`: the gate cookie can carry a `Domain`, and any presented gate cookie can pass, up to a limit.
- `core_plugin_middleware_config-validation`: startup validation of `captchaGateCookieDomains`.
- `core_plugin_middleware_instance-slots`: the list is one of the captcha settings in the ownership key.

## Impact

- Code: `pkg/configuration`, `pkg/captcha`.
- Docs: `docs/configuration.md`, `docs/captcha.md`, `docs/middleware-architecture.md`, and two `knowledge/devdocs` packets.
- Tests: unit tests in both packages and the mock e2e scenario `captcha`.
- No new dependency. The signed cookie value keeps its format.

## Out of scope

- Signing the host into the cookie value, and sharing across unrelated domains.
- A public suffix list.
- IP binding, the grace period, and the cookie's name, `Path`, `SameSite` and `Secure`.
- Answering CORS preflights or adding CORS headers to the challenge page.
- Expiring an older host-only cookie in the browser.
