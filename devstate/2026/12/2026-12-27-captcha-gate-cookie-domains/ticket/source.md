Title: Share a solved captcha across subdomains.

Problem: a captcha decision (by IP, for example) applies to every host behind the plugin, but the gate cookie `crowdsec_captcha_gate` is set without `Domain`, so the browser returns it only to the host where the captcha was solved. The visitor solves one captcha per subdomain. A page on `app.example.com` that calls `api.example.com` with fetch receives challenge HTML it cannot solve.

Facts read in the code at 5219885c (re-check on origin/master):
- `pkg/captcha/gate.go`: the signed payload is version, issue time, bind flag and IP. It holds no host, so a cookie already validates on any host with the same `captchaGateSecret`. Only `setGateCookie` lacks `Domain`.
- `gateCookieValue` uses `r.Cookie`, which returns only the first cookie of that name.
- `pkg/captcha/session.go` carries the captcha settings that identify a shared captcha instance.

Ask:
1. New optional list setting `captchaGateCookieDomains` (e.g. `[example.com, example.org]`), default empty. Empty keeps the present behaviour exactly: host-only cookie.
2. When a captcha is solved, set cookie `Domain` to the shortest listed domain that equals the request host or is a suffix of it after a dot (case-insensitive, port ignored). `apiexample.com` does not match `example.com`. No match: host-only cookie.
3. Accept the request if ANY cookie named `crowdsec_captcha_gate` validates, not only the first. Otherwise an older invalid host-only cookie (secret or IP changed) can hide the new domain cookie and loop the visitor on the challenge. Bound the work per request: an attacker can send many cookies.
4. Validate at startup with an error naming the setting: reject empty entries, entries without a dot, IP addresses, and entries with scheme, port, path or wildcard. No public suffix list is bundled; document that a public suffix such as `co.uk` makes browsers drop the cookie, so the visitor is challenged again.
5. The setting is part of the captcha instance identity, and belongs to the middleware with `captchaEnabled: true`, like the other captcha settings.
6. Docs: the configuration reference and captcha page. State: hosts must share `captchaGateSecret`; it does not work across unrelated domains; the cookie is sent to every subdomain, including ones not behind the plugin, and contains the client IP when `captchaGateBindIp` is true; cross-origin fetch needs `credentials: 'include'`.
7. Tests: domain selection, startup validation, multiple cookies (invalid first, valid second), unchanged cookie when the list is empty, and an end-to-end check across two subdomains if the existing captcha e2e allows it.

Out of scope: signing the host into the payload, sharing across unrelated domains, a public suffix list, changing IP binding or the grace period.

Prior art: AWS WAF token domain lists, https://docs.aws.amazon.com/waf/latest/developerguide/waf-tokens-domains.html. No upstream issue or PR is known; `opd-prepare`/explore may search `maxlerebourg/crowdsec-bouncer-traefik-plugin` and cite one if it exists.

