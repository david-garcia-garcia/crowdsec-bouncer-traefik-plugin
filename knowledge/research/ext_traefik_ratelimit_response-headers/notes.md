# Distributed RateLimit `responseHeaders`

What Traefik documents about the rate-limit response headers of its Distributed RateLimit middleware. The middleware is part of Traefik Hub; its source is not public, so only the pages count.

- `responseHeaders` is a boolean, default `false`. (both pages)
- The Hub page lists `X-RateLimit-Remaining`, `X-RateLimit-Limit`, `X-RateLimit-Period`, `X-RateLimit-Reset`: "The added headers indicate how many tokens are left in the bucket" "after the reservation for the request was made." (`.sources/ref-distributed-rate-limit.md`)
- The Proxy page lists `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, without `X-RateLimit-Period`. (`.sources/distributed-ratelimit.md`)
- Neither page states the unit or format of Reset and Period, which statuses carry the headers, or what happens when the backend sends the same names.

## Weak hint (authority: comment)

The third-party plugin `MichNG/traefik-distributed-rate-limit@83968fb9b13c6e133c584f3c1c8726d22011f30b` follows the same option names. In `distributedratelimit.go` it sends the headers on allowed and on 429 responses, sets them before `next`, uses the burst for Limit, whole seconds rounded up for Reset, and a Go duration string (`10s`) for Period. It is not evidence of what Hub sends.
