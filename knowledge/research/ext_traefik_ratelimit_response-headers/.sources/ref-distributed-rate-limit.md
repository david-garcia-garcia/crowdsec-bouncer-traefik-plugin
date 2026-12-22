---
url: https://doc.traefik.io/traefik-hub/api-gateway/reference/routing/http/middlewares/ref-distributed-rate-limit
title: Distributed RateLimit (Traefik Hub API Gateway)
fetched: 2026-12-22
authority: official
---

`responseHeaders`: "Injects the following rate limiting headers in the response:" X-RateLimit-Remaining, X-RateLimit-Limit, X-RateLimit-Period, X-RateLimit-Reset. "The added headers indicate how many tokens are left in the bucket" "after the reservation for the request was made." Default `false`, not required.
