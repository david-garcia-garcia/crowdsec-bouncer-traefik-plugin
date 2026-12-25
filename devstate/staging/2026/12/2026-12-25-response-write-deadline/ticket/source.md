# Bound the time the plugin spends writing its own responses

Origin of the ask: owner, chat 2026-12-25. Hardening.

## Problem
When the plugin answers a request itself, it writes to the client without a time limit. Traefik sets none by default
(`respondingTimeouts.writeTimeout` is 0). A client that stops reading, or disappears without closing the connection,
keeps the request, its goroutine and the page in memory until the operating system gives the connection up, or with no
limit while the client keeps acknowledging a closed window.

## Desired
1. Every response the plugin writes itself (relayed AppSec page, ban page, captcha page and redirects, ModSecurity
   block, plain-text errors) is bounded by a write deadline the plugin owns, applied through one shared helper.
2. A client that stalls or disappears releases the request when the deadline expires. The final flush is inside it.
3. A request passed to the next handler is never bounded by it, and a kept-alive connection stays usable afterwards.
4. A public setting, `bouncerResponseWriteTimeout`, default 30s, that follows the existing duration settings.
5. A shorter limit the operator set in Traefik is not lengthened where that is avoidable; what remains is documented.
6. `Content-Length` stays on the responses that have it.
7. An expired deadline is a debounced WARN. A client that closed the connection is DEBUG.
8. The docs also recommend Traefik `writeTimeout` and a concurrency limit, and say that the deadline does not bound bursts.

## Out of scope
How AppSec and ModSecurity responses are read, capped, or relayed: a parallel change owns that.
