# Delivery

## Motivation

The plugin answers a blocked request either with its own page (ban, captcha) or by relaying the response a WAF produced. Its own pages already carry `Cache-Control: no-cache, no-store`. The two relay paths did not set any Cache-Control of their own: an AppSec envelope the bouncer relays (a `challenge` with a page, or an action it cannot render that carries a body, such as a custom `tarpit`) and a ModSec sidecar block (any sidecar 3xx or 4xx, copied with its headers and page).

When the WAF itself sends no Cache-Control, the visitor got the block page with none. A 301, 404 or 405 is heuristically cacheable under RFC 9111, so a shared cache or CDN in front of Traefik may store the block page for one visitor's request and serve it to other visitors of the same URL, who were never blocked. The CRS sidecar used in the e2e stack sends no Cache-Control on its 403, so the ModSec case is the default, not a corner.

Upstream fixed the same class of problem in https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/458 (commit c2a052eb), which marks the ban, captcha and AppSec challenge responses no-store. This fork already had no-store on every ban and on the captcha page and redirects, and it has a ModSec leg upstream does not have. What remained here were the two relay paths, with one constraint: CrowdSec marks its static challenge scripts (`fpscanner.js`, `pow-worker.js`) `public, max-age=3600`, and forcing no-store over that would make every challenged visitor download them again.

Priority: P2 — a shared cache in front of Traefik can serve one visitor's block page to others; limited to deployments with such a cache and WAF responses that carry no Cache-Control.

## Implementation

Both relays now set `Cache-Control: no-cache, no-store` as a default before they copy the WAF's headers, so the responder's own Cache-Control wins. In `handleAppsecResponseServeHTTP` the default is set just before the `user_headers` loop, which assigns per name and therefore replaces it when AppSec sends Cache-Control: the challenge scripts keep `public, max-age=3600`, the challenge page keeps CrowdSec's own no-store, and an envelope without one is relayed as `no-cache, no-store`. In `modsecurity.WriteBlock` the default is set before the existing delete-then-copy of the sidecar headers, so a sidecar Cache-Control replaces it and a block without one keeps the default. The value is exactly the one the ban and captcha writers use; no `private`, `max-age` or `Pragma` is added. The plugin's own non-ban answers (404 on an unanswered challenge path, 413, body-read timeout) are unchanged. Not breaking: no setting, default or dependency changes.

Proof: unit tests cover an unknown AppSec action with a body (exactly `no-cache, no-store`), a challenge for `fpscanner.js` whose `user_headers` carry `public, max-age=3600` (exactly that one value), a sidecar 404 without Cache-Control and a sidecar 403 with `max-age=60`; moving either default after the copy, or removing it, fails one of them. On the real stack (Traefik, CrowdSec v1.8.3 AppSec, CRS sidecar) the Pester suites check no-store on the challenge page, `public, max-age=3600` on both challenge scripts and `no-cache, no-store` on the CRS 403.

## What this changes
**Operators.** A relayed AppSec page or ModSec block page without its own Cache-Control now carries `Cache-Control: no-cache, no-store`, so a cache in front of Traefik does not store it; CrowdSec's challenge scripts stay cacheable.
**Admin users.** None.
**Developers.** `modsecurity.WriteBlock` sets `Cache-Control: no-cache, no-store` before it copies the sidecar headers, so a Cache-Control a caller put on the writer beforehand is replaced unless the sidecar sends one.
**End users.** Visitors behind a shared cache are not served a block page that was produced for another visitor's request.
