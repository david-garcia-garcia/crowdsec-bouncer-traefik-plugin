# Proposal

## Why

A solved captcha and a leftover challenge form answer `302` with the request URL in `Location`. When the request target starts with `//`, a browser reads that value as another host. Traefik collapses those slashes by default, but an entry point with `sanitizePath: false` passes them on, and the plugin should not depend on that setting.

Upstream context: maxlerebourg/crowdsec-bouncer-traefik-plugin#452 (open) fixes the same defect there. This is a separate implementation.

## What Changes

- Both redirects write the origin-form path and query of the request, starting with exactly one `/`. They never write a scheme or a host.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_middleware_captcha-routing`: the redirect of a solved challenge form stays on the same origin.
- `core_plugin_middleware_captcha-widget`: the redirect after a solve stays on the same origin.

## Impact

- Code: `pkg/captcha`, and the one call site in `pkg/bouncer`.
- No setting, dependency or stored data changes.

## Out of scope

- The other parts of upstream #452: form reader limits, multipart, the token in the query.
- `OriginFormURI()` itself: AppSec keeps the path the client sent.
