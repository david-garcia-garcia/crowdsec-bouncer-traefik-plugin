[Documentation](README.md) › AppSec

# AppSec

This plugin supports [AppSec](https://doc.crowdsec.net/docs/next/appsec/intro/), CrowdSec's WAF, which offers:

- Low-effort virtual patching.
- Support for your existing ModSecurity rules.
- Classic WAF protection combined with CrowdSec's behavior detection.

AppSec requires CrowdSec 1.6.0 or later, with its AppSec listener turned on. On the plugin, set `appsecEnabled: true`, and `appsecHost` when the listener is not at the default `crowdsec:7422`. `appsecKey` defaults to `lapiKey`. A complete setup, CrowdSec side included, is in [examples/appsec-enabled](../examples/appsec-enabled/README.md).

- [An AppSec check, step by step](#an-appsec-check-step-by-step)
- [Bot detection](#bot-detection)
- [Captcha from AppSec](#captcha-from-appsec)
- [Related pages](#related-pages)

## An AppSec check, step by step

![Animated diagram. The plugin sends a copy of the request to AppSec and waits. AppSec allows it, blocks it, asks for a captcha, or answers with a JavaScript challenge. Only an allowed request reaches the application, and the events of AppSec go to the log processor of CrowdSec.](../.assets/diagrams/appsec.svg)

With LAPI on, the decision of the client IP is checked before AppSec. AppSec also works without LAPI: see [AppSec only](middleware-architecture.md#appsec-only).

## Bot detection

Bot detection needs CrowdSec 1.8 or later. CrowdSec can answer a suspicious request with a JavaScript challenge page instead of a ban. This works out of the box once AppSec is enabled. The challenge page calls back to URLs under `/crowdsec-internal/challenge/`, and those calls must go through this middleware so CrowdSec can verify them. The proof is POSTed to `/crowdsec-internal/challenge/submit` and must reach AppSec with the full form. The default `appsecBodyLimit` of 10MB is enough. A smaller positive limit cuts the proof short. `0` or a negative value means the default 10MB. When AppSec is enabled, this plugin never forwards that prefix to origin: whatever AppSec does not answer there is 404. The exception is a client in `bouncerClientTrustedIps`, which skips every check. A `bypass` or `bypassAppsec` action rule never skips AppSec on that prefix, so a rule such as `\.js$` for static files does not break the challenge. On requests that match a [`captcha` rule](rules.md), the captcha of the rule replaces the challenge. If the middleware already covers every path of the host, you are done. If it only covers some paths (for example `/api`), add a router for ``PathPrefix(`/crowdsec-internal/challenge`)`` with the same middleware. A Content-Security-Policy set by a `headers` middleware listed before this one breaks the challenge: see [Keep a Content-Security-Policy without breaking the challenge or the captcha](how-to/content-security-policy.md). See [CrowdSec bot detection](https://docs.crowdsec.net/docs/next/appsec/bot_detection/intro.md).

## Captcha from AppSec

An AppSec rule or hook can ask for a captcha instead of a ban (`SetRemediation("captcha")`). CrowdSec sends no page with that answer, so the router serves its own captcha, the same one it uses for a CrowdSec captcha decision. Configure a captcha provider on that router; without one, the visitor gets the ban page (`a=ban,r=captcha-downgrade`). A solved captcha lets the visitor through AppSec captchas for the grace period; AppSec bans still apply. The captcha form posts back to the same URL and goes through AppSec first. If AppSec lets that POST through, the plugin still recognises it by the hidden field `crowdsec_captcha_challenge=v1` and checks the answer, so a replaced captcha template must keep that field. AppSec actions this plugin does not know, sent without a page, are served as a ban (`a=ban,r=appsec-action-empty`).

## Related pages

- [Configuration › AppSec](configuration.md#appsec): every setting.
- [Set up the full stack](setup.md#appsec): the CrowdSec side, and how AppSec events become bans.
- [The request body](how-it-works.md#the-request-body): what AppSec reads of a body, and up to which size.
- [Compare the WAFs under load](waf-comparison.md#crowdsec-appsec): CrowdSec inspects one request at a time by default, and `routines` changes it.
- [When a WAF is down](failure-modes.md#when-a-waf-is-down-failure-action-and-backoff).
- [ModSecurity (OWASP CRS)](modsecurity.md): a second WAF, next to AppSec or without it.

More information in the [CrowdSec AppSec documentation](https://doc.crowdsec.net/docs/next/appsec/intro/).
