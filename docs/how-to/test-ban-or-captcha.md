[Documentation](../README.md) › [How-to](README.md) › Test a ban or a captcha

# Test a ban or a captcha from the browser

`bouncerActionRules` can force a ban or a captcha when a request carries a header you choose:

```yaml
bouncerActionRules:
  - name: decision-ban
    headers:
      X-Crowdsec-Decision: "^b$"
    action: [ban]
  - name: decision-captcha
    headers:
      X-Crowdsec-Decision: "^c$"
    action: [captcha]
captchaEnabled: true
captchaProvider: hcaptcha
captchaSiteKey: FIXME
captchaSecretKey: FIXME
captchaGateSecret: FIXME
bouncerEnabled: true
```

The captcha part needs real keys from the provider and the captcha page inside the Traefik container: mount [captcha.html](../../captcha.html) at `/captcha.html`, the default `captchaFilePath`. See [examples/captcha](../../examples/captcha/README.md). To test only the ban, leave out the `decision-captcha` rule and the `captcha*` settings.

Header values are regular expressions, so use `^b$` for an exact match (a bare `b` also matches `abc`).

Then send the header yourself, with a browser header extension, DevTools, or `curl`:

```bash
curl -D - -H "X-Crowdsec-Decision: b" https://app.example/
curl -D - -H "X-Crowdsec-Decision: c" https://app.example/
```

| Value | What you get |
| ----- | ------------ |
| `b` | Ban immediately, with status `bouncerRemediationStatusCode` (default 403). CrowdSec is not consulted. |
| `c` | A captcha, unless an earlier check answers first (a CrowdSec decision, the rate limit, or an AppSec ban) or this browser already solved one. Use `action: [captcha, bypass]` to skip the CrowdSec checks; the rate limit still runs. |
| anything else | No rule matches; the request is checked normally. |

If `c` returns a ban (`a=ban,r=captcha-downgrade` in the verdict header) instead of the captcha page, check the startup log for `crowdsec captcha template unavailable`. At ERROR (`reason` `unloadable`), `captchaFilePath` names a file the plugin cannot read or parse; at WARN (`reason` `empty`), it is set to an empty value. If the log shows `crowdsec bouncer captcha unsubscribed` at each attempt instead, this router has no captcha: set `captchaEnabled: true`, or `captchaInstanceName` to reuse the captcha of another middleware. Likewise, a ban with an empty body while `bouncerBanFilePath` is set comes with `crowdsec bouncer ban template unavailable` at ERROR.

Once you solve the captcha, you will not see it again until the grace period ends. Delete the `crowdsec_captcha_gate` cookie to get challenged again.

Clients listed in `bouncerClientTrustedIps` skip the plugin entirely, including these rules, so test from another address.

Do not leave a header that visitors can set on a public route: anyone could ban or captcha their own requests. Either have an earlier middleware set the header only for traffic you control, or use it on a staging router and remove it afterwards.

All rule conditions and actions are described in [`bouncerActionRules`](../configuration.md#bounceractionrules).

## Test with a real decision

This also checks the connection to CrowdSec. It needs a router that uses LAPI. Add a decision for your IP with `cscli`, replacing `10.0.0.10` with the address the plugin sees for you (the ban page can print it as `{{ .ClientIP }}`; if it is your proxy's address, see [Remediate the visitor, not the proxy](behind-proxy.md)):

```bash
docker compose up -d crowdsec
docker exec crowdsec cscli decisions add --ip 10.0.0.10 -d 10m # this will be effective 10min
docker exec crowdsec cscli decisions remove --ip 10.0.0.10
docker exec crowdsec cscli decisions add --ip 10.0.0.10 -d 10m -t captcha # this will return a captcha challenge
docker exec crowdsec cscli decisions remove --ip 10.0.0.10 -t captcha
```

In `stream` mode, the decision applies after the next refresh (`lapiUpdateIntervalSeconds`, 60 seconds by default). In `live` mode, the default, the plugin remembers each answer for up to `lapiDefaultDecisionSeconds` (60 seconds by default), so if you visited the site just before, a new or removed decision can take that long to show. In `none` mode it applies to the next request. `alone` mode does not read decisions from your CrowdSec.
