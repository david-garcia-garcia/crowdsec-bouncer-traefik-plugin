# Proposal

## Why

A solved captcha is remembered only in a signed cookie of the browser that solved it, on one host name. A client that keeps no cookies, or another application on the same address, is challenged on every request although its IP already solved one.

Prior art: libops/captcha-protect remembers the solve by IP, in the memory of each Traefik process. No upstream issue or PR asks for it here.

## What Changes

- New setting `captchaGateMode` on the middleware with `captchaEnabled: true`: `cookie` (default, unchanged behavior) or `ip`.
- Mode `ip` stores a solve by client IP in Redis for `captchaGracePeriodSeconds`. It sets and reads no cookie.
- New settings `captchaRedisHost`, `captchaRedisPassword`, `captchaRedisPasswordFile`, `captchaRedisDatabase`, read only in mode `ip`.
- `captchaGateSecret` is required only in mode `cookie`.
- `captchaRedisFailureAction`, `captchaRedisBackOffAction` (`captcha` by default, `passthrough`, `ban`) and `captchaRedisUnhealthyBackOffPeriodSecs` decide what a visitor gets when Redis cannot answer.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_middleware_captcha-gate`: the gate has two modes.
- `core_plugin_middleware_config-validation`: startup validation of the mode and its settings.
- `core_plugin_middleware_bouncer`: header reasons `captcha-failure` and `captcha-backoff`.
- `core_plugin_middleware_captcha-siteverify`, `core_plugin_middleware_captcha-widget`: a solve sets the cookie only in mode `cookie`.

## Impact

- Code: `pkg/configuration`, `pkg/captcha`, `pkg/bouncer`. `pkg/ratelimit` shares its log cap through `pkg/logger`.
- Docs, two `knowledge/devdocs` packets, and a mock e2e scenario.
- No new dependency.

## Out of scope

- Both modes at once, and an in-memory store by IP.
- Prefix matching for IPv6, and TLS to Redis.
