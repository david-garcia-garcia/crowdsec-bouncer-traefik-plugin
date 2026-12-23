# Devdocs impact
change: keep-captcha-redirects-on-the-same-origin

## Units
- Captcha request routing — subsystem — `pkg/captcha/captcha.go`
- Inbound request — subsystem — `pkg/clientrequest/request.go`

## Findings
- [x] stale-usage  Captcha request routing — `core_plugin_middleware_captcha-routing` named `req.URL.String()` as the redirect target
- [x] stale-usage  Inbound request — `core_plugin_clientrequest_inbound-request` listed `WriteSolvedRedirect` as a helper on `*http.Request`
