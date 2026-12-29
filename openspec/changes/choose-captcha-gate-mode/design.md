# Design

## Decisions

### The mode is on the captcha owner

Several routers can share a captcha, and all of them have to agree on where a solve is. The mode and the Redis settings are in the ownership key; in mode `cookie` leftover `captchaRedis*` settings are not.

### Own Redis settings

The LAPI cache and the rate limit have their own. Reusing one would make the captcha depend on a leg that may be off. All three can name one server.

### Entry

Key `captcha:pass:<provider>:<hash of the site key>:<ip>`, value the Unix time of the solve, expiry the grace period. The value lets a shorter grace period apply to entries already stored. The provider and site key are the scope, so a solve of one widget never opens another.

### Failure

A lookup or write has 250 ms. An error means no pass, so the captcha is served. After 5 failures in a row the shared admission gate skips Redis for 10 seconds. A visitor who solves the captcha meanwhile gets it again. The pool holds 64 connections, and a wait for a free one is not a failure: otherwise a burst of requests would start the backoff while Redis is healthy.

- Letting requests through was rejected: an outage would open every captcha.
- A cookie as fallback was rejected: the owner asked for one or the other.

### Rate limit

It reads the cookie before counting, on every request. In mode `ip` that would be one Redis call per request, so the pass is read only when the captcha is about to answer: a `captcha` bucket over its limit, a posted challenge form, or a failure or backoff action `captcha`.

## Risks

- Everyone behind one address shares the pass. Documented, and the default stays `cookie`.
- If the plugin sees a proxy address instead of the visitor's, one solve lets everyone in. Documented with a link to the proxy settings.
