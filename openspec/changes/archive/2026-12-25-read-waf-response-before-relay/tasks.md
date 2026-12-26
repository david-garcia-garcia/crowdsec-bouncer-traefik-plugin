# Tasks

## 1. Read, then release

- [x] 1.1 `pkg/wafhop/response.go`: `ResponseBodyLimit`, `ErrResponseTooLarge`, `ReadResponseBody`, `ReleaseResponse`, with unit tests (at the cap, over it, cut in the middle, HEAD, bounded drain).
- [x] 1.2 `pkg/appsec/query.go`: use both; report an oversized response to the gate as success. Test: an oversized 403 on a probe ends the backoff.
- [x] 1.3 `pkg/modsecurity/inspect.go`: use both; return `*Block`; `ErrBlockPageUnusable` with one debounced WARN; a client that left in the middle of the page is `ErrClientDisconnected` and is not recorded. Tests for each.

## 2. Write

- [x] 2.1 `modsecurity.WriteBlock` and `handleAppsecResponseServeHTTP`: same steps, `Content-Length` from the page, a WARN when the write fails.
- [x] 2.2 `serveModSec`: ban page for `ErrBlockPageUnusable`.
- [x] 2.3 Tests: a ModSec block keeps status, headers and page for GET, HEAD, 302, 304 and a chunked sidecar; a write error is logged.

## 3. Proof

- [x] 3.1 Test through `ServeHTTP` with clients that stop reading: `modsecMaxConnections` stalled blocks, and the next request is inspected at once.
- [x] 3.2 The read rules under Yaegi, and stalled clients against a real Traefik with the plugin interpreted.

## 4. Docs

- [x] 4.1 `docs/modsecurity.md`, `docs/failure-modes.md`.
- [x] 4.2 Devdocs `core_plugin_modsecurity_inspect.md`, `core_plugin_wafhop_shared-request.md`, `core_plugin_appsec.md`, `core_plugin_lapi_query-round-trip.md`.
