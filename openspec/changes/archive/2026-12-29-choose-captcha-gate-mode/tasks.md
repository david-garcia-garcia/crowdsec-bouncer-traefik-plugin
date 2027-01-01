# Tasks

- [x] 1. Add `captchaGateMode` and `captchaRedis*` to `pkg/configuration`, with defaults and per-mode validation; verify with table tests
- [x] 2. Add the Redis store of solves in `pkg/captcha`, and use it in mode `ip` for the solve and for `Check`; verify pass, scope, expiry, outage, canceled client and ownership key, and one solve under Yaegi
- [x] 3. Make the rate limit read only the cookie before it counts; verify that no Redis command is sent under the limit
- [x] 4. Share the DEBUG log cap of the Redis library lines from `pkg/logger`
- [x] 5. Add the mock e2e scenario `captcha-ip`
- [x] 6. Add the failure and backoff actions of the captcha Redis; verify each action before and after the gate trips
- [x] 7. Document the mode, how to choose, and what an outage does
