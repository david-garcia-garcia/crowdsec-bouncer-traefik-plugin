[Documentation](README.md) › Your own rules

# Your own rules

Not every ban or captcha comes from CrowdSec. [`bouncerActionRules`](configuration.md#bounceractionrules) forces one on the requests that match a country, a path, a host, a method, a header or a cookie. The rule is part of the middleware configuration: it needs no logs and no LAPI, and it never expires.

A rule can also skip checks: see [Rules that skip a check](#rules-that-skip-a-check). Every field and action is in [BouncerActionRules](configuration.md#bounceractionrules).

- [A captcha by country](#a-captcha-by-country)
- [Allow only some countries](#allow-only-some-countries)
- [Ban before or after CrowdSec](#ban-before-or-after-crowdsec)
- [A rule or a CrowdSec decision](#a-rule-or-a-crowdsec-decision)
- [Rules that skip a check](#rules-that-skip-a-check)

## A captcha by country

This one shows a captcha to every visitor from three countries, behind Cloudflare:

```yaml
bouncerActionRules:
  - name: captcha-some-countries
    headers:
      CF-IPCountry: "^(CN|RU|KP)$"
    action: [captcha]
```

It needs two pieces:

- **The country, in a header.** Cloudflare sends `CF-IPCountry`. Without a CDN, put [traefik-geoblock](https://github.com/david-garcia-garcia/traefik-geoblock) before the plugin, as in the [geoenrich example](../examples/geoenrich-decisions/README.md), and match `X-IPCountry`. Visitors must not be able to set the header themselves: anyone who reaches Traefik without passing through the CDN could choose their country.
- **A captcha on the same middleware** ([step 6 of the setup](setup.md#the-steps)). Without one, the visitor gets a ban instead.

The other checks still run. The CrowdSec decision, the rate limit and AppSec come first, so an attack is blocked and not challenged. ModSecurity comes after, once the captcha is solved. The rule's captcha replaces the captcha or the [bot-detection challenge](appsec.md#bot-detection) AppSec would ask for on those requests; an AppSec ban still applies. After solving the captcha, the visitor is not asked again for [`captchaGracePeriodSeconds`](configuration.md#captchagraceperiodseconds). With `action: [ban]`, the rule answers at once and no other check runs, unless it has [`stage: afterLapi`](#ban-before-or-after-crowdsec).

*Check:* open the site from one of those countries, or [force a captcha with a test header](how-to/test-ban-or-captcha.md). The verdict header says `a=captcha,r=rules`.

## Allow only some countries

A leading `!` negates a condition. This rule bans every visitor whose country is not on the list:

```yaml
bouncerActionRules:
  - name: allowed-countries
    headers:
      CF-IPCountry: "!^(ES|PT|FR)$"
    action: [ban]
```

A request without the header is banned too, because a missing header is matched as an empty value. If the country lookup fails, that is every visitor. To let those requests through, add an empty alternative: `"!^(ES|PT|FR|)$"`. Addresses in [`bouncerClientTrustedIps`](configuration.md#bouncerclienttrustedips) never reach the rules.

The CDN or the middleware that adds the header must replace the one sent by the visitor, not add a second one: with `CN` and `ES` both present, the rule does not match.

## Ban before or after CrowdSec

A `ban` rule answers before CrowdSec is asked. With `stage: afterLapi` it answers after the CrowdSec decision and before the rate limit:

```yaml
bouncerActionRules:
  - name: allowed-countries
    headers:
      CF-IPCountry: "!^(ES|PT|FR)$"
    action: [ban]
    stage: afterLapi
```

| | `beforeLapi` (default) | `afterLapi` |
| - | - | - |
| A client that CrowdSec bans | Counted for the rule: `plugin:rules:allowed-countries` | Counted for CrowdSec, under the origin of the decision |
| A client with a CrowdSec captcha decision | Banned by the rule | Gets the captcha first, and the ban once it is solved |
| Any other client | Banned by the rule | Banned by the rule |
| Cost | None | The CrowdSec lookup. In `live` and `none` mode it can be a call to LAPI |

In both, the request is not counted by the rate limit and does not reach AppSec or ModSecurity. The [usage metrics](how-to/metrics.md) show the origins.

## A rule or a CrowdSec decision

CrowdSec can also hold the decision for a country. Choose by who has to control it:

| | Rule in the plugin | Decision in CrowdSec |
| - | ------------------ | -------------------- |
| Where | `bouncerActionRules` | `cscli decisions add --scope Country --value FR --type captcha -d 24h` |
| Lasts | As long as it is in the configuration | Until it expires or is deleted |
| Applies to | The routers that use the middleware | Every router that maps the country header |
| Can combine | Country with path, host, method, headers and cookies | Country only |
| Set up | The rule | [Match a country or an ASN](how-to/country-or-asn.md) |

## Rules that skip a check

Action rules skip single steps of the [order of the checks](how-it-works.md#order-of-the-checks):

| Action | LAPI | Rate limit | AppSec | ModSec |
| ------ | ---- | ---------- | ------ | ------ |
| `bypass` | skipped | runs | skipped | skipped |
| `bypassLapi` | skipped | runs | runs | runs |
| `bypassRateLimit` | runs | skipped | runs | runs |
| `bypassAppsec` | runs | runs | skipped | runs |
| `bypassModsec` | runs | runs | runs | skipped |

`bypassCaptcha` skips no step: it only stops this router from answering with a captcha (see [Keep captchas off API routes](how-to/captcha-off-api-routes.md)). Under `/crowdsec-internal/challenge/` a `bypass` or `bypassAppsec` rule does not skip AppSec (see [AppSec](appsec.md)). A rule with a `path` skips nothing when the request path can be read more than one way (see [BouncerActionRules](configuration.md#bounceractionrules)).
