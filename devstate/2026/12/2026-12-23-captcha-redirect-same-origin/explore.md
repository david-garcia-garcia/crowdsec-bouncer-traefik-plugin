# Explore

## Concepts
- `captcha.Client.ServeHTTP` (`pkg/captcha/captcha.go`): validates a solve, mints the gate cookie, answers `302`.
- `captcha.Client.WriteSolvedRedirect` (same file): answers `302` to a second-tab form when the gate cookie is already valid.
- `clientrequest.Request.OriginFormURI()` (`pkg/clientrequest/request.go`): owner of the escaped path plus query, without scheme or host. AppSec already reads it.
- Call sites of `WriteSolvedRedirect`: 1 in production (`pkg/bouncer/bouncer_serve_captcha.go`), 1 in tests (`pkg/captcha/zzz_routing_test.go`). Roots searched: the whole tree except `vendor/`, `devstate/` and the OpenSpec archive.
- Reproduce, Go server with the same `http.Redirect(w, r, r.URL.String(), 302)` call: target `//evil.example/` gives `Location: //evil.example/`; target `http://evil.example/x` gives `Location: http://evil.example/x`; `/\evil.example/` gives `/%5Cevil.example/`.
- Reproduce, which targets Traefik passes on (whoami behind a file-provider router):
  - v3.8.3 and v2.11 with default settings: `//evil.example/x` arrives as `/evil.example/x`.
  - v3.8.3 with `entryPoints.<name>.http.sanitizePath: false`: the access log shows `RequestPath` `//evil.example/x` on the router, so the path arrives unchanged.
- The whole chain (plugin inside Traefik with `sanitizePath: false`) was not run.

## Decisions
- Chosen: both redirects build `Location` from `OriginFormURI()`, with all leading slashes reduced to one, in one helper in `pkg/captcha`.
- Chosen: `WriteSolvedRedirect` takes `clientrequest.Request`, like `ServeHTTP`, so it reads the same owner.
- Rejected: change `OriginFormURI()` itself. AppSec must see the path the client sent.
- Rejected: trim backslashes too, as upstream does. `url.URL.EscapedPath` already writes them as `%5C`; a test row holds that.
- Live contract: `core_plugin_middleware_captcha-routing` and `core_plugin_middleware_captcha-widget`.

## Open questions
- Q: Can a visitor reach this defect with Traefik's default settings?
  Rank: additive asked — no contract moves; Desired 1
  Decision: resolved — no. Traefik collapses the leading slashes before the middleware. It takes an entry point with `sanitizePath: false`. The fix still lands, because the plugin should not depend on that setting; priority P3.
  By: explore
- Q: Who owns the request path without scheme or host?
  Rank: bounded asked — `WriteSolvedRedirect` changes its parameter, 1 production and 1 test call site migrated; Desired 1
  Decision: resolved — `clientrequest.Request.OriginFormURI()`. The captcha package reads it and does not rebuild it.
  By: explore
