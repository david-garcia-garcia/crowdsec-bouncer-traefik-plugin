# Security

1. [judgement] Client-controlled trust — `pkg/bouncer/bouncer_serve_captcha.go:40` — a captcha form sent with no Content-Length skips the redirect; where the rate limit observes and can answer with a captcha, that form is not charged either, and it reaches the application
   Fix: Accept and keep documented, or read a streamed body for the marker
   Status: skipped
   Argument: The change spec limits the redirect to requests with a Content-Length, so a stream is never held back. Nothing is unblocked: an enforcing step still answers the form before this point, and an enforcing rate limit does not charge it either.
