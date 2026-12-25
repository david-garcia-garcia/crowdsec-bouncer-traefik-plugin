# Delivery

## Motivation
The plugin answers some requests itself: ban page, captcha page, AppSec page or challenge, ModSecurity block, plain-text errors. It wrote those responses with no time limit, and Traefik sets none by default (`writeTimeout` is 0).

A client that asks for a page and then stops reading keeps the request, its goroutine and the page in memory until it leaves. Measured on Traefik v3.8.3: 1,000 such requests for a 288 KB AppSec page keep about 930 MiB resident, against about 210 MiB when the same pages are read. Over HTTP/2, a client can also hold a 1.3 KB ban page.

An operator can already bound this with Traefik's entry point `writeTimeout`, but that limit also cuts long downloads of the application.

Priority: P2 — a few clients can hold memory on a proxy that does not set `writeTimeout`, and a workaround exists

## Implementation
All responses of the plugin go through one writer, `pkg/answerwriter`, built in `Bouncer.ServeHTTP`. It sets a write deadline when the response starts, flushes the response inside it, and clears it so the connection can be reused. The request passed to the application gets the original writer and has no such limit.

The limit is `bouncerResponseWriteTimeout`, `30s` by default. A shorter Traefik `writeTimeout`, on the entry point or on the router, still applies. Pages of up to 4 KB keep their `Content-Length`.

Tested: a client that stops reading, a second request on the same connection after the deadline, and a slow response of the application, over HTTP/1.1 and HTTP/2, compiled and under Yaegi v0.16.3. In Traefik v3.8.3 with a 3 s limit, 100 to 200 stalled requests on each kind of page (AppSec, ModSecurity, ban, captcha) ended after 3 s.

Not covered by the limit:
- How many responses are written at once. A burst still needs the memory of all of them. The docs recommend a limit of simultaneous requests per client, such as Traefik's `inFlightReq`, which was not tested here.
- An HTTP/2 client that stops reading its TCP connection behind a large window. Traefik's own `writeTimeout` does not cut it either (measured).
- An HTTP/1.1 client that never finishes sending a small request body (up to 256 KiB): Traefik's `readTimeout` releases it, as before. If it finishes after the limit, it no longer gets the page.
- Traefik before v3.7.17, where the response is written without a limit. HTTP/3 was not tested.

A parallel change to how AppSec and ModSecurity responses are read touches the same lines of `handleAppsecResponseServeHTTP`. Expect a small conflict there; neither pull request needs the other.

## What this changes
**Operators.** New setting `bouncerResponseWriteTimeout` (`30s`, per router, cannot be turned off). A client that needs more than 30 seconds to download a page of the plugin is now cut; raise the setting for large pages. New WARN `client did not receive the response before the write deadline; response cut`, at most every 5 seconds. A client that closes the connection is now logged at DEBUG, not WARN (AppSec and ban page) or INFO (captcha page).
**Admin users.** None.
**Developers.** A new step that answers a request goes in `answerRequest`. It gets its response controller from `answerwriter.Controller(rw)` and does not log client write errors.
**End users.** None.
