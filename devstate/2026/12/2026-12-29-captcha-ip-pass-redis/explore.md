# Explore

## Concepts

- `captcha.Client` (`pkg/captcha/captcha.go`): the shared captcha instance. It owns how a solve is remembered, so every router that names the instance gets the same choice.
- `Client.Check`: two production call sites (roots searched: `pkg/`, `plugin.go`): `handleCaptchaKindServeHTTP`, when a captcha is due, and `serveRateLimit`, on every request of a policy with a `captcha` bucket.
- `simpleredis.SimpleRedis` (utilities v1.0.16, vendored): `Get(ctx, key)`, `Set(ctx, key, data, seconds)`, `IsMiss(err)`. `New` does not dial.
- `admission.Gate`: skips a failing backend for a cooldown; used by AppSec, ModSec, LAPI and the rate limit.
- `clientrequest.Request.IPAddrString()`: the one owner of the client address.

```
captcha due -> gate mode cookie: valid gate cookie?  -yes-> continue
            -> gate mode ip:     pass in Redis?      -yes-> continue
                                       | no, or Redis cannot answer
               challenge -> provider accepts -> cookie: Set-Cookie | ip: SET in Redis -> 302
```

- Reproduce: `tests/e2e/mock/scenarios/captcha/run.sh` step "GET without cookie still serves the captcha page" shows the present behavior after a solve from the same IP.
- Outside facts: in-tree only.

## Decisions

- Chosen: `captchaGateMode`, `cookie` (default) or `ip`, on the captcha owner. `ip` uses its own `captchaRedis*` settings.
- Rejected: reading the cookie and Redis together. The owner asked for a choice.
- Rejected: the LAPI cache. Captcha would depend on LAPI again, which `2026-09-17-captcha-stateless-gate` removed on purpose.
- Rejected: the rate-limit Redis settings. A captcha instance can exist without a rate limit.
- Live contract: `core_plugin_middleware_captcha-gate`, `core_plugin_middleware_config-validation`.

## Open questions

- Q: What does a visitor get in mode `ip` when Redis cannot answer?
  Rank: additive asked — new mode this change creates; Desired line 1
  Decision: assumed — the captcha, also right after solving it, until Redis answers. Never a ban and never a free pass; there is no failure-action setting. After 5 failures in a row Redis is skipped for 10 seconds, so challenged requests do not each wait for the timeout.
  By: explore
- Q: Which Redis settings does mode `ip` use?
  Rank: additive asked — new config keys; Desired line 1
  Decision: assumed — its own `captchaRedisHost`, `captchaRedisPassword`, `captchaRedisPasswordFile` and `captchaRedisDatabase`. They may point to the server of the rate limit or of LAPI.
  By: explore
- Q: What scopes the entries when captcha instances share a Redis?
  Rank: additive asked — new Redis keys; Desired line 2
  Decision: assumed — the provider and its site key. Instances with the same pair share passes; a solve of one widget does not open another. `captchaGateSecret` signs the cookie, so mode `ip` does not require it.
  By: explore
- Q: Who owns the client address?
  Rank: additive asked — reuses an existing unit; Desired line 2
  Decision: resolved — `clientrequest.Request.IPAddrString()`, the value the cookie binds to.
  By: explore
- Q: Does the rate limit look up the pass on every request?
  Rank: bounded incidental — changes one of the 2 call sites of `Client.Check` in `pkg/`; no Desired line names it
  Decision: assumed — no. In mode `ip` the pass is read once a `captcha` bucket is over its limit. The client goes through in both modes; in mode `ip` the bucket keeps counting it.
  By: explore
