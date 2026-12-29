# Explore

## Concepts

- `captcha.Client` (`pkg/captcha/captcha.go`): the shared captcha instance. It owns the gate and is where the pass by IP belongs, so every router that names the instance gets it.
- `Client.Check`: two production call sites (roots searched: `pkg/`, `plugin.go`): `handleCaptchaKindServeHTTP`, when a captcha is due, and `serveRateLimit`, on every request of a policy with a `captcha` bucket.
- `simpleredis.SimpleRedis` (utilities v1.0.16, vendored): `Get(ctx, key)`, `Set(ctx, key, data, seconds)`, `IsMiss(err)`. `New` does not dial.
- `admission.Gate`: skips a failing backend for a cooldown; used by AppSec, ModSec, LAPI and the rate limit.
- `clientrequest.Request.IPAddrString()`: the one owner of the client address.

```
captcha due -> cookie valid? -yes-> continue
                  | no
               pass by IP in Redis? -yes-> continue
                  | no, or Redis cannot answer
               challenge -> provider accepts -> store the pass by IP, set the cookie, 302
```

- Reproduce: `tests/e2e/mock/scenarios/captcha/run.sh` step "GET without cookie still serves the captcha page" shows the present behavior after a solve from the same IP.
- Outside facts: in-tree only.

## Decisions

- Chosen: a pass store inside `pkg/captcha`, with its own `captchaRedis*` settings, read after the cookie.
- Rejected: the LAPI cache. Captcha would depend on LAPI again, which `2026-09-17-captcha-stateless-gate` removed on purpose.
- Rejected: the rate-limit Redis settings. A captcha instance can exist without a rate limit.
- Rejected: replacing the cookie. The cookie still works while Redis is down, and it costs no network call.
- Live contract: `core_plugin_middleware_captcha-gate`, `core_plugin_middleware_config-validation`.

## Open questions

- Q: What does a request get when Redis cannot answer?
  Rank: additive asked — new store this change creates; Desired line 1
  Decision: assumed — the captcha. A valid cookie still passes. Never a ban and never a free pass, so there is no failure-action setting. After 5 failures in a row the store skips Redis for 10 seconds, so challenged requests do not each wait for the timeout.
  By: explore
- Q: Which Redis settings does the store use?
  Rank: additive asked — new config keys; Desired line 1
  Decision: assumed — its own `captchaRedisEnabled`, `captchaRedisHost`, `captchaRedisPassword`, `captchaRedisPasswordFile` and `captchaRedisDatabase`, named like `lapiRedis*`. They may point to the same server.
  By: explore
- Q: What scopes the entries?
  Rank: additive asked — new Redis keys; Desired line 2
  Decision: assumed — `captchaGateSecret`, as for the cookie: instances with the same secret share passes. The key holds a short MAC of the secret, never the secret.
  By: explore
- Q: Who owns the client address?
  Rank: additive asked — reuses an existing unit; Desired line 2
  Decision: resolved — `clientrequest.Request.IPAddrString()`, the value the cookie binds to.
  By: explore
- Q: Does the rate limit look up the pass on every request?
  Rank: bounded incidental — changes one of the 2 call sites of `Client.Check` in `pkg/`; no Desired line names it
  Decision: assumed — no. The rate limit reads the cookie alone before it counts, and the pass by IP is read once a `captcha` bucket is over its limit. The client goes through in both cases; the difference is that a client with only a pass by IP keeps being counted.
  By: explore
