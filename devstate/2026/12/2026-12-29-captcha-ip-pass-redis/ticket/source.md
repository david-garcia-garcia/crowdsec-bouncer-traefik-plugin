# Caller spec (chat, 2026-12-29)

Add support for storing the captcha pass by client IP, which requires Redis. An earlier version of the
plugin remembered a solved captcha by IP; the present one remembers it only in a signed browser cookie.
Propose it as a PR.

Origin of the ask: a comparison with libops/captcha-protect v1.16.0, which remembers a solved captcha by
client IP, in the memory of each Traefik process. No upstream issue or PR of
maxlerebourg/crowdsec-bouncer-traefik-plugin asks for this; its own captcha grace is a cache entry by IP.

Correction by the owner (chat, 2026-12-29): it must be a knob. Whoever configures a captcha chooses the cookie or the IP with Redis.

Owner (chat, 2026-12-29), on what happens when that Redis is down: it needs knobs that govern it, as the other legs have.
