# Delivery

## Motivation
A visitor who solves a captcha gets a signed cookie, and that cookie is the only record of the solve. It counts for one browser and one host name.

A client that does not keep the cookie is challenged again, although its address already solved a captcha. Three cases show it: a client without cookie storage is challenged on every request; a second browser or application on the same address starts from zero; and a visitor who solved the captcha on `www.example.com` is asked again on `shop.example.com`.

No setting remembers a solve by address. A site with clients that cannot keep cookies has to accept the repeated challenges or stop asking those clients for a captcha.

Priority: P2 — real end-user pain for clients that keep no cookie, with a limited blast radius

## Implementation
A new setting on the middleware that sets up the captcha chooses one of two places for a solve: the signed cookie, or Redis under the client IP. The two are never combined.

With the IP choice, a right answer writes one Redis entry, scoped by captcha provider and site key, that expires with the grace period. When a captcha is due, the plugin looks that entry up instead of reading the cookie. Every Traefik replica on the same Redis sees it.

Each Redis call has at most 250 ms. If Redis does not answer, `captchaRedisFailureAction` decides: the captcha (default), a ban, or letting the visitor through. After 5 failures in a row Redis is skipped for a cooldown, and `captchaRedisBackOffAction` decides.

The rate limit normally checks the cookie before it counts a request. With the IP choice it counts first, and asks Redis only when it is about to answer with a captcha, so ordinary requests cost no extra Redis call. As a result, captcha buckets keep counting an address that already solved the captcha, and let it through.

## What this changes
**Operators.** `captchaGateMode: ip` with `captchaRedisHost` (and optionally `captchaRedisPassword`, `captchaRedisPasswordFile`, `captchaRedisDatabase`) remembers solves by IP. The default, `cookie`, behaves as before. In mode `ip`, `captchaGateSecret` is not required, everyone behind one address shares a solve, `captchaRedisFailureAction`, `captchaRedisBackOffAction` and `captchaRedisUnhealthyBackOffPeriodSecs` decide what an outage does, and ERROR `crowdsec captcha redis unavailable` reports it.
**Admin users.** None.
**Developers.** `captcha.Client.Check` can call Redis, so call it only when a captcha is due; `CheckCookie` is the check that never leaves the process.
**End users.** On a site that chooses mode `ip`, one solved captcha counts for every client on that address, without a cookie, until the grace period ends.
