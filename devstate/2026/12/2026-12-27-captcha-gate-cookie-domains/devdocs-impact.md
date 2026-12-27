# Devdocs impact
change: share-captcha-across-subdomains

## Units
- Captcha gate cookie — subsystem — `pkg/captcha/gate.go`, `pkg/captcha/captcha.go`
- Config validation — subsystem — `pkg/configuration/captcha_gate_cookie_domains.go`, `validateEnabledCaptchaSettings`
- Instance slots — subsystem — `pkg/captcha/session.go` (captcha `OwnershipKey`)
- Inbound request — subsystem — `clientrequest.Request.Hostname()`, read by `gateCookieDomainFor`

## Findings
- [x] stale-usage  Inbound request — `core_plugin_clientrequest_inbound-request` named the helper `gateCookieValue`, which this change deletes, and did not list `gateCookieDomainFor` among the readers of `Hostname()`
