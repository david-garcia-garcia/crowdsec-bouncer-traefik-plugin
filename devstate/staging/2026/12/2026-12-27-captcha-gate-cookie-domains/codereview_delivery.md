# Delivery

## Motivation
A captcha decision, for example one on the visitor's IP, applies to every host behind the plugin. The cookie that remembers the solve, `crowdsec_captcha_gate`, is set without a `Domain`, so the browser returns it only to the host where the captcha was solved. A visitor who solves it on `www.example.com` is asked again on `shop.example.com`, and once more on every other subdomain.

It is worse for calls between subdomains. A page on `app.example.com` that calls `api.example.com` with `fetch` receives the challenge page instead of its data, and a script cannot solve a captcha.

The check also reads only the first cookie of that name. That is enough while each cookie belongs to one host. Once a browser can hold one for the host and one for the domain, it sends both, usually the older one first. An old cookie that is no longer valid, because the IP or the secret changed, would then hide the valid one, and the visitor would be challenged in a loop.

AWS WAF solves the same problem with [token domain lists](https://docs.aws.amazon.com/waf/latest/developerguide/waf-tokens-domains.html). No upstream issue or PR asks for this.

Priority: P2 — visitors solve one captcha per subdomain and calls between subdomains fail; `bypassCaptcha` rules are a partial workaround

## Implementation
- **Setting.** `captchaGateCookieDomains` is an optional list on the middleware with `captchaEnabled: true`. One function in `pkg/configuration` trims, lower-cases, checks, de-duplicates and sorts it; startup validation, the captcha instance key and the captcha client all use its result. An entry that is not a bare domain with a dot stops the middleware with an error that names the setting. The syntax check is the one `http.SetCookie` applies, so an accepted entry is always written.
- **Cookie domain.** After a solve, the cookie gets the shortest listed domain that equals the request host or that the host ends with after a dot. Without a match, or with an empty list, the `Set-Cookie` header is the same as before. The signed value does not change: it never held a host.
- **Check.** The request passes when any of its first 10 gate cookies is valid. The limit bounds the signature work an attacker can cause. This also applies with an empty list.
- **Instance identity.** The normalized list is part of the key of the shared captcha instance. An empty list keeps the present key.
- **Proof.** Unit tests cover each rule. The mock end-to-end scenario solves on `app.example.com` with a curl cookie jar, passes on `api.example.com`, and is still challenged on `apiexample.com`. curl is not a browser: cookie order and preflight behaviour were measured separately on Edge.

**Turning it off.** Emptying the list makes new cookies host-only again. Domain cookies already issued stay valid until they expire.

**Rolling back to an older plugin version.** A valid domain cookie keeps working, because the signed value is the same. The older version reads only the first gate cookie, though. If a visitor's domain cookie has become invalid (their IP or the secret changed), it can hide the new cookie they get from solving again, and they are challenged until the old one expires, after `captchaGracePeriodSeconds` (24 hours by default). The same can happen on replicas that still run the older version during a rollout. Nothing is stored on the server, so there is no data to migrate.

## What this changes
**Operators.** Optional `captchaGateCookieDomains: [example.com]` on the captcha middleware shares a solve across subdomains; every host needs the same `captchaGateSecret` and `captchaGateBindIp`, and the browser sends the cookie to every subdomain, also those not behind the plugin.
**Admin users.** None.
**Developers.** None.
**End users.** With the list set, one solved captcha counts on all the subdomains of a listed domain; with or without it, an old invalid cookie does not hide a valid one.
