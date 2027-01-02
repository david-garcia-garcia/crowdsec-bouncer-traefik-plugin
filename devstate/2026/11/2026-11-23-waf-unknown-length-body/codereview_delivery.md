# Delivery

## Motivation

Reported upstream as [maxlerebourg/crowdsec-bouncer-traefik-plugin#405](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/405), "Silent 403 on HTTP/2 requests with an empty body (restic repo creation)". Upstream closed it with [maxlerebourg/crowdsec-bouncer-traefik-plugin#434](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/434), merged on 2026-12-06. This PR supersedes fork PR [#204](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/204), which fixed the AppSec side only, on a base older than the per-leg split, `pkg/wafhop` and the ModSec leg.

Both WAF legs read the client body before they judge a request. `wafhop.IsBodyUnreadable` puts any HTTP/2 or HTTP/3 request that has a body but no `Content-Length` into an "unreadable" class, and nothing in that class is read:

- **AppSec** (`pkg/appsec/query.go`): for POST, PUT and PATCH, `bouncerAppsecFailureAction` decides. With the default `passthrough`, AppSec gets a bodyless GET and the body reaches origin uninspected. With `ban`, AppSec is never queried and the client gets 403. `restic init` against `rest-server` sends `POST <repo>/?create=true` over HTTP/2 with an empty body and no `Content-Length`, so it is silently banned.
- **ModSec** (`pkg/modsecurity/inspect.go`): same rule under `bouncerModsecFailureAction`, default `passthrough`, so the sidecar gets the headers only.
- **DELETE** without `Content-Length` goes headers-only on both legs whatever the failure action, while the same DELETE with the header has its body inspected.

`Content-Length` is optional in HTTP/2 and HTTP/3. With default settings, any client can skip body inspection on both WAFs by leaving the header out. One failure action covers both "the WAF gave no answer" and "the client sent no length", so an operator cannot let restic through without also failing open when the WAF is down. Nothing proved, either, that no default configuration reads a request body without bound.

The fork does not port #434 as merged:

- The client-controlled `Content-Type` picks the path. `application/grpc`, `application/grpc+*` and `application/connect+*` stay unreadable, so with `crowdsecAppsecUnreadableBodyBlock: false` a request that claims gRPC still skips inspection.
- There is no plugin deadline. A stalled body ends only at Traefik's `readTimeout`.
- HTTP/2 and HTTP/3 methods other than POST, PUT and PATCH without `Content-Length` stay headers-only.
- It changes the AppSec leg only. The fork has no `crowdsecAppsecUnreadableBodyBlock` (per-leg failure actions replace it) and also runs a ModSec leg with the same bypass.

Priority: P1 — production is unsafe today: with the default failure actions, any HTTP/2 or HTTP/3 client skips body inspection on AppSec and ModSec by leaving out `Content-Length`.

## Implementation

Bodies of unknown length are not a separate class: `IsBodyUnreadable`, `IsMethodWithBody`, AppSec's `errUnreadableBody` and both drop branches are deleted. Each leg reads every body it forwards through the one shared `wafhop.ReadBody`. AppSec reads POST, PUT, PATCH and DELETE, truncated at `appsecBodyLimit`. ModSec reads any method, with 413 over `modsecBodyLimit`. A body AppSec read whole is reused by ModSec with no second read and no second timer.

When `ContentLength < 0` (HTTP/1.1 chunked, HTTP/2, h2c, HTTP/3), `ReadBody` reads under a total per-leg deadline: `appsecBodyReadTimeoutSeconds` / `modsecBodyReadTimeoutSeconds`, default 30, minimum 1. Each key sits on its leg's Client and in that leg's reclaim identity, because leg instances are shared by owner. The deadline:

- A `time.AfterFunc` timer runs only while this call reads from the client.
- When it fires, it calls `SetReadDeadline(time.Now())` on a per-request `*http.ResponseController` the bouncer builds from `rw`. If there is no controller, or the call fails, it closes the body instead.
- `timedOut := !timer.Stop()` is checked before `IsClientGone`, because on HTTP/1.1 the cut also cancels the request context.
- The success path sets no deadline, so Traefik's `readTimeout` still bounds the rest of an oversize body.
- There is no goroutine, `select` or atomic type of the plugin's own, and the parameter is the concrete controller (an interface holding it panics under Yaegi v0.16.1, measured).

On expiry both legs return `wafhop.ErrBodyReadTimeout`. One bouncer handler answers HTTP 400 with `error:body-read-timeout`: no ban, no dropped metrics, no failure action, no gate record, `next` not called. It also writes a debounced (5 s per leg) WARN with `ip`, `method`, `host`, `path` (no query) and `timeoutSeconds`, naming the timeout key and the `bypassAppsec` / `bypassModsec` action. The answer is 400, like the other "client body did not arrive whole" cases, rather than a ban that would count a slow client as a WAF drop. Each failure action covers only a WAF that gave no verdict. `appsecBodyLimit <= 0` maps to 10 MiB through `configuration.EffectiveAppsecBodyLimit`, both in `Prepare` (so 0, negative values and 10485760 hash to one reclaim identity) and in `New`. `ReadBody` has no uncapped mode.

Proof:

- Unit tests in `wafhop`, `appsec`, `modsecurity`, `configuration` and `bouncer` cover the restic shape reaching origin on both legs, a 400 under every failure action, the HTTP/1.1 cut through a real `httptest` server on each leg, and the WARN debounce. A Yaegi v0.16.1 test runs the deadline path.
- A root-package test drives `CreateConfig` + `New` + `ServeHTTP` natively and under Yaegi with a lazily generated, byte-counting 2 GiB body. With `appsecBodyLimit` omitted, `0` or `-1`, each with `Content-Length`, HTTP/1.1 chunked and HTTP/2, at most 10485761 bytes are read before `next`. ModSec alone answers 413 after at most 8388609. Both legs read at most the larger limit plus one. Only an explicit larger limit reads a body whole.
- The mock AppSec e2e on Traefik v3.7.19 answers stalled HTTP/1.1 chunked and HTTP/2 bodies with 400 at the 2 s deadline (asserted between 1.5 and 3.5 s), before the client ends the body at 5 s. The real ModSec e2e over h2c lets the restic shape through, blocks an XSS body sent without a length, and answers a stalled body with 400 `error:body-read-timeout`.

## What this changes
**Operators.** Breaking: (1) `appsecBodyLimit` 0 or negative means the 10 MiB default, and there is no unlimited value; (2) request bodies without `Content-Length` are read and inspected on both WAFs under `appsecBodyReadTimeoutSeconds` / `modsecBodyReadTimeoutSeconds` (default 30), and a body that does not arrive in time gets HTTP 400 `error:body-read-timeout`, so routes that stream request bodies (gRPC client or bidirectional streaming, Connect streaming, slow uploads) need a `bouncerActionRules` `bypassAppsec` / `bypassModsec` (or `bypass`) rule or a higher timeout, see [Run streaming request bodies through the WAF legs](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/master/docs/how-to/streaming-request-bodies.md); (3) failure actions no longer cover the client's own body: a body that cannot be read or does not arrive in time gets HTTP 400 (ModSec over its limit 413) whatever `bouncerAppsecFailureAction` / `bouncerModsecFailureAction` say. The HTTP/1.1 read cut at the deadline is measured on Traefik v3.7.19 (mock e2e); HTTP/3 is not measured.
**Admin users.** None.
**Developers.** `appsec.Client.Query` takes a `*http.ResponseController`, `modsecurity.Client.Inspect` takes one instead of `failureAction`, `wafhop.ReadBody` takes the controller and a timeout and requires `limit >= 1`, `wafhop.IsBodyUnreadable` / `IsMethodWithBody` are removed, and the new `wafhop.ErrBodyReadTimeout` (aliased as `appsec.ErrBodyReadTimeout`) must be handled apart from `ErrClientBodyRead`.
**End users.** A client that sends a body without `Content-Length`, such as `restic init` over HTTP/2, reaches the application after inspection instead of getting a silent 403 or skipping inspection, and a request body that does not end within the timeout gets HTTP 400.
