# Devdocs impact
change: choose-captcha-gate-mode

## Units
- Captcha gate mode and IP pass — pattern — `pkg/captcha/ip_pass.go`
- Captcha gate validation — pattern — `validateCaptchaGate`
- Library log cap — pattern — `logger.CappedAtDebug`

## Findings
- [x] language-gap  Captcha gate mode, IP pass — `core_plugin_middleware_captcha-gate` had only the cookie
- [x] stale-usage  Captcha gate validation — `core_plugin_middleware_config-validation` required the gate secret in every mode
- [x] stale-usage  Past-captcha — `core_plugin_middleware_captcha-routing` and `core_plugin_decisionstore` named only the cookie
- [x] stale-usage  Rate-limit leg — `core_plugin_ratelimit` called `Check` where the code calls `CheckCookie`, and named the old log cap
