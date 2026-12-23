# Delivery

## Motivation
After a visitor solves a captcha, the plugin answers `302` so the browser loads the page again. A second tab that submits an already solved form gets the same kind of answer. Both copied the request URL into `Location`.

When the request path starts with two slashes, for example `//evil.example/x`, that `Location` is `//evil.example/x`, and a browser reads it as another site. A link to the protected site could then send the visitor somewhere else right after they solved the captcha.

Traefik's default settings prevent this: v2.11 and v3.8.3 were measured, and both turn `//evil.example/x` into `/evil.example/x` before the request reaches the plugin. An entry point with `sanitizePath: false` passes the path on unchanged, and only there can the defect appear. The full chain, with the plugin inside such a Traefik, was not run.

Upstream context: [maxlerebourg/crowdsec-bouncer-traefik-plugin#452](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/452) (open) fixes the same defect there, together with form-reader changes that are not part of this pull request. This is a separate implementation.

Priority: P3 — Traefik's default path cleaning already blocks it, so no current user harm is known; only entry points with `sanitizePath: false` are exposed

## Implementation
Both redirects now build `Location` in one helper, `sameOriginLocation`. It takes the path and query the plugin already keeps for AppSec (`OriginFormURI()`), which never has a scheme or a host, and reduces the leading slashes to one. AppSec still receives the path exactly as the client sent it.

The new test covers both redirects with double and triple slashes, a backslash, absolute-form targets and an ordinary path with an encoded slash and a query. The double-slash and absolute-form rows fail with the previous code.

## What this changes
**Operators.** None.
**Admin users.** None.
**Developers.** `captcha.Client.WriteSolvedRedirect` takes a `clientrequest.Request` instead of an `*http.Request`.
**End users.** After a captcha, the browser always stays on the same site.
