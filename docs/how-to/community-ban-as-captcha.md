[Documentation](../README.md) › [How-to](README.md) › Show a community ban as a captcha

# Show a community ban as a captcha

CrowdSec's community blocklist and the blocklists you subscribe to list addresses reported elsewhere, not only ones that attacked your site. A captcha lets a real visitor behind a listed address continue, while decisions from your own CrowdSec still ban.

`bouncerOriginBasedDecisionRemap` softens decisions from specific origins on this router only. Set it on the middleware that protects the router (`bouncerEnabled: true`). For example, to show a captcha instead of a ban to IPs from the community blocklist or from one list:

```yaml
bouncerOriginBasedDecisionRemap:
  CAPI:
    ban: captcha
  lists:firehol_level1:
    ban: captcha
```

- The outer key is the origin: `CAPI` (community blocklist), `lists` (every blocklist), or `lists:<name>` (one blocklist). Origins are case-sensitive. When both `lists` and `lists:<name>` are set, that blocklist uses only its own entry. Decisions from your own CrowdSec have the origin `crowdsec`, and manual ones `cscli`.
- The inner key is what CrowdSec decided (`ban` or `captcha`); the value is what this router does instead (`captcha` or `pass`).
- `pass` lets the request through the decision check; AppSec still runs if enabled.
- Rules do not chain: with `ban: captcha` and `captcha: pass`, a ban becomes a captcha, not a pass.

Any other combination, such as `captcha: ban`, stops the middleware from loading.

The router needs a [captcha](../concepts.md#remediation) configured (`captchaEnabled: true` with a provider, or a `captchaInstanceName`); otherwise the remapped captcha is served as a ban. On a request that a [`bypassCaptcha`](captcha-off-api-routes.md) rule matches, a ban remapped to a captcha stays a ban. Two routers sharing one LAPI connection can remap differently (see [Share connections between routers](../middleware-architecture.md)).

The remap changes what this router does with a decision that the LAPI connection already has. To not download the decisions of an origin at all, for every router on the connection, use [`lapiOrigins`](../configuration.md#lapiorigins).

## Check it

Set [`bouncerRemediationHeadersCustomName`](verdict-in-access-logs.md) and look at the header of a blocked response. Its `o=` part is the origin to use as the outer key: `a=ban,r=lapi,o=lists:firehol_level1` becomes `a=captcha,r=lapi,o=lists:firehol_level1` once the remap applies. `a=ban,r=captcha-downgrade` means that the router has no usable captcha.

To try it without waiting for a listed address, add a temporary `cscli: {ban: captcha}` entry and [ban your own IP with `cscli`](test-ban-or-captcha.md#test-with-a-real-decision).
