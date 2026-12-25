# Test coverage

1. [hard] Critical path unproven — `pkg/captcha/captcha.go:177` — no test fails when the captcha page logs a client write error at INFO again
   Fix: Render the captcha page to a client that is gone and check the log
   Status: done
   Argument: `TestServeHTTP_clientWriteErrorIsNotLogged` covers a client that is gone and a broken template.
