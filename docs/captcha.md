[Documentation](README.md) › Captcha

# Captcha

A captcha lets a doubtful visitor prove they are a person, instead of being banned. It is not a check: it is an answer that the checks can give.

- [What can ask for a captcha](#what-can-ask-for-a-captcha)
- [How a captcha works](#how-a-captcha-works)
- [Providers](#providers)
- [Set it up](#set-it-up)
- [Share a solved captcha across subdomains](#share-a-solved-captcha-across-subdomains)
- [Related pages](#related-pages)

## What can ask for a captcha

- A CrowdSec [decision](decisions.md#what-a-decision-is) of type `captcha`, or a ban [turned into a captcha](how-to/community-ban-as-captcha.md) on this router.
- One of [your own rules](rules.md), for example for a whole country.
- A [rate-limit](rate-limit.md) bucket with `action: captcha`.
- An [AppSec](appsec.md#captcha-from-appsec) rule.
- A [failure action](failure-modes.md) set to `captcha`, while a backend is down.

## How a captcha works

The visitor gets a challenge page. After the provider accepts the answer, the plugin sets a signed cookie, `crowdsec_captcha_gate`, and redirects the visitor to the same URL. That browser is not challenged again for `captchaGracePeriodSeconds` (default 24 hours). By default the cookie only works from the IP that solved the captcha (`captchaGateBindIp`). Nothing is stored in the decision cache.

- By default the cookie is valid for one host name: a visitor who solved the captcha on `www.example.com` is asked again on `shop.example.com`. To avoid that, [share it across subdomains](#share-a-solved-captcha-across-subdomains). It is marked `Secure` only over HTTPS.
- A form or API call that a captcha interrupts is not sent again: after the captcha, the visitor lands on the same URL with a GET and has to repeat the action.
- The plugin sends the visitor's IP to the provider with the answer, and the `User-Agent` too with EU CAPTCHA.
- Traefik needs direct outbound access to the provider: `HTTP_PROXY` and `HTTPS_PROXY` are ignored.

![Animated diagram. A captcha decision shows the captcha page. The visitor solves it, the plugin checks the answer with the provider, sets a signed cookie and redirects to the same URL. With a valid cookie the request goes on, although the captcha decision is still there. A ban decision answers 403 and cannot be solved.](../.assets/diagrams/captcha.svg)

## Providers

- [hCaptcha](https://www.hcaptcha.com/) (`hcaptcha`)
- [reCAPTCHA](https://www.google.com/recaptcha/about/) (`recaptcha`)
- [reCAPTCHA Enterprise](https://cloud.google.com/recaptcha/docs/introduction) (`recaptcha-enterprise`)
- [Turnstile](https://www.cloudflare.com/products/turnstile/) (`turnstile`)
- [EU CAPTCHA](https://eu-captcha.eu/) (`eucaptcha`). An answer that the provider marks as training (`train: true`) is refused, so nobody passes while the site is in training mode.
- Any other widget, for example [Wicketkeeper](https://github.com/a-ve/wicketkeeper) (`custom`)

## Set it up

To serve captchas, set `captchaEnabled: true` together with the `captcha*` settings. Setting only `captchaProvider` is not enough. All captcha settings are in [Configuration › Captcha](configuration.md#captcha).

The repository ships a ready-to-use page, [`captcha.html`](../captcha.html) ([screenshot](introduction.md#what-it-looks-like)). Traefik does not expose the plugin's own files, so download it and mount it in the Traefik container at `/captcha.html`, or at the path you set in [`captchaFilePath`](configuration.md#captchafilepath). Without a readable file, every captcha is served as a ban, and the plugin logs `crowdsec captcha template unavailable` at startup. A complete setup is in [examples/captcha](../examples/captcha/README.md).

## Share a solved captcha across subdomains

List the parent domain in [`bouncerCaptchaGateCookieDomains`](configuration.md#bouncercaptchagatecookiedomains), on the middleware of each router that serves the site:

```yaml
bouncerCaptchaGateCookieDomains:
  - example.com
```

A captcha solved on `app.example.com` then also counts on `api.example.com` and on `example.com` itself, until `captchaGracePeriodSeconds` ends.

An entry can be the host itself or any domain above it, not only the one directly above. For a captcha solved on `a.b.example.com`:

| Entry in the list | Where the solved captcha counts |
| --- | --- |
| none | Only `a.b.example.com` |
| `a.b.example.com` | `a.b.example.com` and its subdomains |
| `b.example.com` | `b.example.com` and all its subdomains |
| `example.com` | `example.com` and all its subdomains |
| `c.example.com` (a sibling) | Only `a.b.example.com`: the entry does not cover the host |
| `x.a.b.example.com` (below the host) | Only `a.b.example.com`: the entry does not cover the host |
| `com` | Nowhere: an entry without a dot stops the middleware at startup |

When several entries cover the host, the shortest one is used: with both `example.com` and `b.example.com` in the list, the captcha counts on all of `example.com`. To share only below `b.example.com`, list only that domain.

It is a setting of the router, not of the captcha: sites that share one captcha with [`captchaInstanceName`](configuration.md#captchainstancename) can each list their own domain.

```yaml
middlewares:
  captcha: # provider, keys, secret and page, once
    plugin:
      bouncer:
        captchaEnabled: true
        captchaInstanceName: shared
        # captchaProvider, captchaSiteKey, captchaSecretKey, captchaGateSecret...
  site-a:
    plugin:
      bouncer:
        bouncerEnabled: true
        captchaInstanceName: shared
        bouncerCaptchaGateCookieDomains: [site-a.example]
        # LAPI, AppSec... as on any router
  site-b:
    plugin:
      bouncer:
        bouncerEnabled: true
        captchaInstanceName: shared
        bouncerCaptchaGateCookieDomains: [site-b.example]
```

The `captcha` middleware also has to be attached to a router: see [Connections on a router with no backend](middleware-architecture.md#connections-on-a-router-with-no-backend).

A router without the list still accepts a cookie shared by another one. Only the captchas solved on that router count on one host.

Before you set it:

- **Use the same `captchaGateSecret` on every host.** Routers that share one captcha already do. If two middlewares list the same domain with different secrets, each one overwrites the cookie of the other, and the visitor is asked again on every change of host.
- **Use the same `captchaGateBindIp` too.** A captcha solved on a host with `false` does not count on a host with `true`. With `true`, the visitor also has to reach both hosts from the same IP: IPv6 on one and IPv4 on the other are two different IPs.
- **Unrelated domains cannot share.** A captcha solved on `example.com` never counts on `example.org`, even with both in the list.
- **The browser sends the cookie to every subdomain**, also to those that are not behind the plugin. With `captchaGateBindIp: true` the cookie contains the visitor's IP; with `false`, a server that receives the cookie can reuse it from any IP. List a domain only if you trust all its subdomains.
- **Do not list a public suffix such as `co.uk`.** The plugin does not detect it, and browsers drop the cookie, so the visitor is asked again and again.
- **Serve all the hosts over HTTPS.** Once the browser holds the `Secure` cookie of an HTTPS host, it ignores the one that a plain HTTP host of the same domain sets.

### Calls from one subdomain to another

A page on `app.example.com` that calls `api.example.com` with `fetch` has to ask for cookies to be sent:

```js
fetch('https://api.example.com/items', { credentials: 'include' })
```

The browser sends some calls, for example those with a JSON body, only after a CORS preflight: an `OPTIONS` request without cookies. While the visitor is subject to a captcha, the plugin answers the preflight with the captcha page, and the call fails even after the captcha is solved. If your application answers preflights itself, let them through on the router of the API:

```yaml
bouncerActionRules:
  - name: cors-preflight
    method: "^OPTIONS$"
    action: [bypassCaptcha]
```

The call itself is still checked: without a valid cookie it gets the captcha. See [Keep captchas off API routes](how-to/captcha-off-api-routes.md) for what `bypassCaptcha` does not cover.

## Related pages

- [reCAPTCHA Enterprise](recaptcha-enterprise.md): keys from Google Cloud.
- [Keep captchas off API routes](how-to/captcha-off-api-routes.md).
- [Keep a Content-Security-Policy without breaking the challenge or the captcha](how-to/content-security-policy.md).
- [Test a ban or a captcha](how-to/test-ban-or-captcha.md).
