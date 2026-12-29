# Nitpicks

1. [hard] Name for the scope — `pkg/captcha/ip_pass.go:136` — `call` is a vague verb; the body admits through the gate, bounds the time, runs one Redis command and records the outcome
   Fix: Rename to `runRedisCommand`
   Status: done
   Argument: corrected as the Fix says.
2. [hard] Symmetry and consistency — `pkg/captcha/captcha.go:217` — `Check` in mode `ip` traces `captcha:Check` with `gateMode` (line 204), while the cookie path traces the same message without it
   Fix: Add `"gateMode", configuration.CaptchaGateModeCookie` to the trace in `CheckCookie`
   Status: done
   Argument: corrected as the Fix says.
3. [hard] Symmetry and consistency — `pkg/configuration/configuration.go:958` — the cookie branch of `validateCaptchaGate` still says the secret "cannot be empty when CaptchaProvider is set", which is no longer the condition; the `ip` branch names `CaptchaGateMode`
   Fix: Use `CaptchaGateSecret: cannot be empty when CaptchaGateMode is "cookie"`
   Status: done
   Argument: corrected as the Fix says.
4. [judgement] Symmetry and consistency — `pkg/captcha/session.go:65` — `ownershipFrom` leaves leftover `captchaRedis*` out of the key in mode `cookie`, but keeps the unused `GateSecret` and `GateBindIP` in it in mode `ip`, so changing an unused setting opens a new instance with a new backoff state
   Fix: Fill `GateSecret` and `GateBindIP` only in mode `cookie`, or record why they stay
   Status: done
   Argument: corrected as the Fix says.
