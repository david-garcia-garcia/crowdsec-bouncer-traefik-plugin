# Captcha gate cookie

## Language

**Captcha gate cookie**:
HttpOnly `crowdsec_captcha_gate` issued after Validate Pass. Payload is versioned, HMAC-SHA256 signed with `captchaGateSecret`. Grace is not stored in the connection cache. Used in gate mode `cookie`.
_Avoid_: `{ip}_captcha`, `CaptchaDoneValue`, reusing `CaptchaSecretKey` for the gate MAC, leftover `bouncerCaptchaGateSecret`

**Captcha gate mode**:
`captchaGateMode` on the captcha owner: `cookie` (default) or `ip`. It says where a solve is remembered; the modes exclude each other.
_Avoid_: reading the cookie in mode `ip`, a cookie fallback while Redis is down

**IP pass**:
The Redis entry of a solve in gate mode `ip` (`ipPassStore`): `captcha:pass:<provider>:<hash of the site key>:<ip>`, value the Unix time of the solve, expiry the grace period.
_Avoid_: `{ip}_captcha`, the LAPI cache, `rateLimitRedis*`

## Overview

In mode `cookie`, configure `captchaGateSecret` (or file) when `captchaEnabled` is true. In mode `ip`, configure `captchaRedisHost`; the secret is not used. Optional `captchaGateBindIp` (default true) ties the cookie to `req.IPAddrString()` as `clientrequest.New` stored it (`core_plugin_clientrequest_inbound-request.md`).

## How to use

- Validation: `pkg/captcha.Client.Check(req)` reads the cookie, or in mode `ip` the IP pass in Redis. Call it only when a captcha is due.
- On every request (the rate-limit step) call `CheckCookie`: it never leaves the process, and is false in mode `ip`.
- After solve: `ServeHTTP` calls `rememberSolve`, which sets the gate cookie or writes the IP pass, then 302.
- `Check` returns a `GateCheck`. When Redis cannot answer in mode `ip`, `OutageAction` carries the owner's `captchaRedisFailureAction`, or `captchaRedisBackOffAction` with `BackingOff` while `admission.Gate` skips Redis (5 failures in a row, `captchaRedisUnhealthyBackOffPeriodSecs`). `handleCaptchaKindServeHTTP` is the one place that applies it. A wait for a free connection and a rejected password get the failure action but do not trip the gate.
- Cookie-only mode: set `captchaGateBindIp` false; payload uses bind flag `0` and empty IP segment.
- Set `Secure` iff `req.Scheme()` is `https`. Captcha MUST NOT read `X-Forwarded-Proto` or `Request.TLS`. Do not copy `GetRemoteIP` hop trust into captcha. Scheme owner: `core_plugin_clientrequest_inbound-request.md`.

## Key files

- `pkg/captcha/gate.go`
- `pkg/captcha/ip_pass.go`
- `pkg/captcha/captcha.go`
- `pkg/clientrequest/request.go`
- `pkg/configuration/configuration.go`

## Gotchas

- In mode `ip` the leg state is `rl=block` with `a=pass` for a solved IP over a `captcha` bucket: the bucket keeps counting it.
- IPv4 addresses in the payload use `SplitN` parsing (dots in IP are allowed).
- Rotating `captchaGateSecret` invalidates outstanding gate cookies.
- Captcha does not read proto or TLS. `wss`, `Forwarded`, vendor proto aliases, and `URL.Scheme` are not a set proto at `New`; they do not become scheme `https` unless TLS is set.
