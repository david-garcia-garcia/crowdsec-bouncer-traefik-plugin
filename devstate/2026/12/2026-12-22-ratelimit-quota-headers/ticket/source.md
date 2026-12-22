# Send the X-RateLimit-* headers of Traefik's distributed rate limit, opt-in

## Ask (owner, in chat, 2026-12-22, translated from Spanish)

"I would like to support what is missing: it does not send RateLimit-* headers. Can you generate a PR with opd-workflow to support those headers, which should be activated via config just as Traefik's official distributed rate limiter does?"

This takes the follow-up in `knowledge/debt/2026-11-20-rate-limit-ratelimit-response-headers.md`. Delete that file when it lands. No upstream PR or issue is known.

## Verified facts

- Traefik Hub's Distributed RateLimit has a boolean `responseHeaders`, default `false`. Its reference page lists `X-RateLimit-Remaining`, `X-RateLimit-Limit`, `X-RateLimit-Period`, `X-RateLimit-Reset` and says the headers "indicate how many tokens are left in the bucket" after the reservation for the request.
  https://doc.traefik.io/traefik-hub/api-gateway/reference/routing/http/middlewares/ref-distributed-rate-limit
- The Traefik Proxy page for the same middleware lists three of them, without `X-RateLimit-Period`.
  https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/distributed-ratelimit/
- Neither page states the unit of Reset or Period, whether allowed responses carry the headers, or how several limits combine. Do not claim more parity than that.
- The IETF fields (`RateLimit`, `RateLimit-Policy`) are still an Internet-Draft (draft-ietf-httpapi-ratelimit-headers-12) and a different scheme.
- The vendored utilities v1.0.12 already return `Limit`, `Remaining`, `Period` and `Reset` in `tokenbucket.Status` and `windowcounter.Status`. `pkg/ratelimit` drops them when it maps to its own `Status`. No extra Redis call and no library change is needed.
- `rateLimitResponseHeaders` (default `true`) exists here and controls `Retry-After` only.

## Conductor choices (not stated by the owner; explore checks them, and they go on the card as assumed)

1. Header names are Traefik's `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Period`, `X-RateLimit-Reset`, because the owner named that middleware as the model. The unprefixed IETF names are out of scope.
2. A new owner-side boolean, proposed name `rateLimitQuotaHeaders`, default `false`. Reusing `rateLimitResponseHeaders` would switch the headers on for every existing install, because it defaults to true. `Retry-After` behaviour does not change.
3. It is part of the owner's policy: subscribers do not read their own value, and it enters the ownership key like the other policy settings.
4. Sent on allowed responses and on rate-limit answers.
5. With several buckets, one set of values: the answering bucket on a deny; otherwise the enforcing bucket (`ratelimit` or `captcha`) that is closest to its limit. `log` buckets never supply the values.
6. No headers when nothing was charged (bypass, no matching bucket, no owner) or when the counter failed.
7. Reset and Period are whole seconds rounded up, Reset relative to now.

## Points explore must settle with evidence

- What happens when the backend sets its own `X-RateLimit-*` headers. Headers set on the writer before `next` may end up duplicated by Traefik's proxy. Decide and document.
- What Reset means for each algorithm (sliding window: end of the current window, not full recovery; token bucket: until full), so the docs say it precisely.
- Buffered sliding window: Remaining is one replica's view.

## Out of scope

IETF fields, queuing, a memory store, LAPI/AppSec/ModSec answers, changes to traefik-middleware-utilities.

## Done when

Setting validated and documented (`docs/configuration.md`, `docs/rate-limit.md`), specs and usage docs updated, unit tests for both algorithms, multi-bucket selection, off by default, deny and allow, and a Yaegi-safe implementation with a real-stack e2e assertion.
