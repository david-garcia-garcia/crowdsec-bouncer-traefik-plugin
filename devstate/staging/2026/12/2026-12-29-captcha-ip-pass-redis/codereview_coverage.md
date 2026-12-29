# Test coverage

1. [hard] Edge case untested — `pkg/captcha/ip_pass.go:84` — the 250 ms bound on a Redis that accepts and does not answer has no test. `TestIPGate_redisFailureServesTheCaptcha` uses immediate error replies only; with the budget raised to 30 s and `CommandTimeout` removed, every IPGate test stays green
   Fix: Test a Redis stand-in that never replies: `Check` is false and a solve still gets its 302, each within a bound well under the 900 ms library default
   Status: done
   Argument: test added in pkg/captcha/zzz_ip_pass_test.go.
2. [hard] Critical path untested — `pkg/captcha/ip_pass.go:82` — no test proves that `captchaRedisPassword` and `captchaRedisDatabase` reach Redis. Tests only check validation and the ownership key; with `Pass` and `Database` removed from `simpleredis.Config`, every IPGate test stays green
   Fix: Record the commands in `connectiontest.Redis` and assert `AUTH <password>` and `SELECT <database>` before the first GET
   Status: done
   Argument: test added in pkg/captcha/zzz_ip_pass_test.go.
3. [judgement] Happy path only — `pkg/captcha/captcha.go:313` — no test proves that closing the captcha releases its Redis client; with `c.ipPasses.close()` removed, every IPGate test stays green
   Fix: After a solve, call `Client.Close` and assert that the stand-in sees its connection closed
   Status: done
   Argument: test added in pkg/captcha/zzz_ip_pass_test.go.
4. [judgement] Happy path only — `pkg/captcha/ip_pass.go:129` — `remember` ignores the request context on purpose, so a visitor who leaves after the provider accepted still gets the pass; the canceled-client test covers `call` only, not a solve
   Fix: Solve with a canceled request context and assert that the IP then passes
   Status: done
   Argument: test added in pkg/captcha/zzz_ip_pass_test.go.
