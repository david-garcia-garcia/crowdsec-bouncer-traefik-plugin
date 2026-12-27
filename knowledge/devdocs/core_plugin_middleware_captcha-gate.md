# Captcha gate cookie

## Language

**Captcha gate cookie**:
HttpOnly `crowdsec_captcha_gate` issued after Validate Pass. Payload is versioned, HMAC-SHA256 signed with `captchaGateSecret`. Grace is not stored in the connection cache.
_Avoid_: `{ip}_captcha`, `CaptchaDoneValue`, reusing `CaptchaSecretKey` for the gate MAC, leftover `bouncerCaptchaGateSecret`

## Overview

Configure `captchaGateSecret` (or file) when `captchaEnabled` is true. Optional `captchaGateBindIp` (default true) ties the cookie to `req.IPAddrString()` as `clientrequest.New` stored it (`core_plugin_clientrequest_inbound-request.md`). Optional `bouncerCaptchaGateCookieDomains` (default empty, a router setting) gives the cookie a `Domain`, so subdomains share a solve; empty keeps it host-only. The signed value holds no host.

## How to use

- Validation: `pkg/captcha.Client.Check(req)` reads the cookie only; stale cache grace keys are ignored. It accepts any valid one among the first 10 cookies named `crowdsec_captcha_gate` (`maxCheckedGateCookies`), in request order: a host-only cookie and a `Domain` cookie arrive together, usually the older first. Cookies with another name do not count.
- Cookie `Domain`: `gateCookieDomainFor` returns the shortest listed domain that equals `req.Hostname()` or is a suffix of it after a dot, else `""` (host-only). The list belongs to the router, not to the shared captcha: `bouncer.New` reads it with `configuration.BouncerCaptchaGateCookieDomainList` and passes it to `Client.ServeHTTP`. It is not on the ownership key. `Check` does not read it, so a router without the list accepts a cookie another router shared.
- After solve: `ServeHTTP` sets the gate cookie then 302; no cache write.
- Cookie-only mode: set `captchaGateBindIp` false; payload uses bind flag `0` and empty IP segment.
- Set `Secure` iff `req.Scheme()` is `https`. Captcha MUST NOT read `X-Forwarded-Proto` or `Request.TLS`. Do not copy `GetRemoteIP` hop trust into captcha. Scheme owner: `core_plugin_clientrequest_inbound-request.md`.

## Key files

- `pkg/captcha/gate.go`
- `pkg/captcha/captcha.go`
- `pkg/bouncer/bouncer_serve_captcha.go`
- `pkg/configuration/bouncer_captcha_gate_cookie_domains.go`
- `pkg/clientrequest/request.go`
- `pkg/configuration/configuration.go`

## Gotchas

- IPv4 addresses in the payload use `SplitN` parsing (dots in IP are allowed).
- Rotating `captchaGateSecret` invalidates outstanding gate cookies.
- A `Host` written with a trailing dot (`app.example.com.`) gets a host-only cookie: browsers drop `Domain=example.com` there. `Hostname()` removes that dot, so `gateCookieDomainFor` compares the raw `req.Host`.
- `http.SetCookie` silently drops an invalid `Domain`. Read the list only through `BouncerCaptchaGateCookieDomainList`, never from `Config` directly.
- In the mock e2e scenario `captcha`, `127.0.0.1` matches no entry (host-only cookie), and `*.example.com` hosts go through curl `--resolve` with a cookie jar.
- Captcha does not read proto or TLS. `wss`, `Forwarded`, vendor proto aliases, and `URL.Scheme` are not a set proto at `New`; they do not become scheme `https` unless TLS is set.
