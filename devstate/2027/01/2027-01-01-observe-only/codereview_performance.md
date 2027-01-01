# Performance

1. [judgement] Body read for the marker — `pkg/bouncer/bouncer_serve_captcha.go:40` — a router that observes and has a captcha buffers each POST of up to 64 KiB before next, also without a WAF leg
   Fix: Accept; the read is capped and needs a Content-Length
   Status: skipped
   Argument: Bounded at 64 KiB per request by captchaFormMaxBytes, only while something observes, and a larger declared body is not read.
