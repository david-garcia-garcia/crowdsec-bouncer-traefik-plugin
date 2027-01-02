# Delivery

## Motivation
An operator who adds the plugin to a site in production, or adds one more check to it, cannot see what it would block before it blocks. A CRS rule that matches a checkout form, or a limit of 10 requests per minute on a path that a mobile app polls, is found when customers get HTTP 403 or 429.

The only trial available is a rate-limit bucket with `action: log`. It covers one check of four, and writes to the Traefik log. Traffic is analysed in the verdict header, where a request over such a bucket says nothing.

That header has a gap of its own. The states of the checks come only with `bouncerRemediationHeadersLegStates`, which is off by default. Without it, a request that passed because AppSec was down looks the same as one that AppSec allowed: neither has a header.

Left alone, operators tune on live visitors, or leave checks off.

Priority: P2 — operators have no safe trial on real traffic; the workaround covers one check only

## Implementation
Each router resolves once which steps observe. `ServeHTTP` sets the mode before each step, and every writer of a verdict asks for it before any side effect: drop count, status, header, cookie, page, captcha provider call. A step that observes keeps its verdict and reports "not written", so the request goes on as after a passthrough. Right before the application, the first kept verdict goes on the verdict header with the values of an enforced one and `m=observe` last. A later step that enforces replaces it, without `m`.

The mode belongs to the router, so two routers on one shared connection can differ. Bodies go on whole, those over `modsecBodyLimit` included.

The states of the checks are always part of the header, so their setting is removed. The bucket action `log` is removed with its log line.

## What this changes
**Operators.** Five new settings, all off by default: `bouncerObserveOnly`, `bouncerLapiObserveOnly`, `bouncerRateLimitObserveOnly`, `bouncerAppsecObserveOnly`, `bouncerModsecObserveOnly`. **BREAKING, migration:** (1) **before upgrading**, change every rate-limit bucket that has `action: log`: until it is changed, the routers that use that middleware answer 404. To try a limit, use `bouncerRateLimitObserveOnly` on the router. (2) `bouncerRemediationHeadersLegStates` is removed. Traefik ignores the key, so it can be deleted at any time. (3) With `bouncerRemediationHeadersCustomName` set, requests that pass now carry the header too, and visitors see it. A dashboard that counts the presence of the header must filter on `a`. A router that observes the rate limit sends no `X-RateLimit-*` headers, also with `rateLimitQuotaHeaders` on. Observed AppSec or ModSec events can still make CrowdSec ban a visitor.

**Admin users.** None.

**Developers.** A consumer of the verdict header reads it by key: values are longer, requests that pass have `a=pass`, and `m=observe` marks a verdict that was not applied.

**End users.** With a header name set, every response shows the verdict header, including which protections exist and which are down, unless the operator hides it.
