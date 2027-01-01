# Test coverage

1. [hard] Edge case untested — `pkg/bouncer/bouncer.go:239` — the look for a leftover form runs between the body that ModSec left half read and the switch to full duplex; no test had a captcha on a router that lets a body over modsecBodyLimit through
   Fix: Compare the bytes next reads on a router with a captcha, for a body under and over the 64 KiB form cap, with and without Content-Length, on HTTP/1.1 and HTTP/2
   Status: done
   Argument: TestObserveOnly_bodyOverTheLimitOfARouterWithACaptcha in afcf6cf8; it passes, so no product defect was behind it.
