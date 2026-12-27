# Performance

1. [judgement] Hot-path full scan or compile — `pkg/captcha/gate.go:123` — `req.Cookies()` builds every cookie of the request, not only the gate cookies, so the parse grows with the Cookie header; the HMAC work stays at 10 per call
   Fix: Read only the gate cookies with `Request.CookiesNamed` when go.mod reaches Go 1.23
   Status: skipped
   Argument: judgement; bounded by the server header size limit, and Go 1.25.6 refuses more than 3000 cookies. `CookiesNamed` is not available at the Go 1.22 floor.
