[Documentation](README.md) › Captcha

# Captcha

A captcha lets a doubtful visitor prove they are a person, instead of being banned. It is not a check: it is an answer that the checks can give.

- [What can ask for a captcha](#what-can-ask-for-a-captcha)
- [How a captcha works](#how-a-captcha-works)
- [Providers](#providers)
- [Set it up](#set-it-up)
- [Related pages](#related-pages)

## What can ask for a captcha

- A CrowdSec [decision](decisions.md#what-a-decision-is) of type `captcha`, or a ban [turned into a captcha](how-to/community-ban-as-captcha.md) on this router.
- One of [your own rules](rules.md), for example for a whole country.
- A [rate-limit](rate-limit.md) bucket with `action: captcha`.
- An [AppSec](appsec.md#captcha-from-appsec) rule.
- A [failure action](failure-modes.md) set to `captcha`, while a backend is down.

## How a captcha works

The visitor gets a challenge page. After the provider accepts the answer, the plugin sets a signed cookie, `crowdsec_captcha_gate`, and redirects the visitor to the same URL. That browser is not challenged again for `captchaGracePeriodSeconds` (default 24 hours). By default the cookie only works from the IP that solved the captcha (`captchaGateBindIp`). Nothing is stored in the decision cache.

- The cookie is valid for one host name: a visitor who solved the captcha on `www.example.com` is asked again on `shop.example.com`. It is marked `Secure` only over HTTPS.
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

## Related pages

- [reCAPTCHA Enterprise](recaptcha-enterprise.md): keys from Google Cloud.
- [Keep captchas off API routes](how-to/captcha-off-api-routes.md).
- [Keep a Content-Security-Policy without breaking the challenge or the captcha](how-to/content-security-policy.md).
- [Test a ban or a captcha](how-to/test-ban-or-captcha.md).
