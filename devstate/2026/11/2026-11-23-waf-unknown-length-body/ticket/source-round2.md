# Rebase and land PR #237: inspect request bodies of unknown length on AppSec and ModSec

## Upstream origin
- Upstream PR: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/434 (commit 66efcb3c, "buffer non-streaming HTTP/2+ request bodies without Content-Length")
- Upstream issue: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/405
- Fork PR being landed: https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/237 (branch `2026-11-23-waf-unknown-length-body`, head dd7a7913, base 302a9183 from 2026-11-23, title starts with [NOMERGE]); supersedes fork #204.
- The delivery card MUST cite the upstream PR and issue in its Motivation.

## Problem (verified 2026-12-20 on origin/master 8ea3178b)
`wafhop.IsBodyUnreadable` (`pkg/wafhop/body.go`) classes any HTTP/2 or HTTP/3 body without Content-Length as unreadable and never reads it. With the default `passthrough` failure action on both legs, AppSec gets a bodyless GET (`pkg/appsec/query.go` newAppsecBodyRequest) and ModSec gets no body (`pkg/modsecurity/inspect.go`): any client bypasses body inspection by omitting Content-Length. With `ban`, legitimate clients (restic init) get 403.

## Owner decision (2026-12-20)
Land the design of PR #237 (read its card/body for the full design): every body is read through `wafhop.ReadBody`; bodies of unknown length are read under a total per-leg deadline (`time.AfterFunc` + `http.ResponseController.SetReadDeadline`, no plugin goroutine), and a timeout answers HTTP 400 `error:body-read-timeout` with no ban and no failure action. `appsecBodyLimit <= 0` maps to 10 MiB.

The branch is ~4 weeks behind master (many merges since: #236 backoff, #238, #231, #239, #243, #244, #248, #228 rate limit, #190 ModSec...). Bring the change onto current master (rebase, or re-apply on a fresh branch if the rebase is unmanageable), resolve conflicts, keep its tests, docs, devdocs and specs coherent with current master.

Additional owner requirements:
1. README: add a bullet (in the "what this fork adds"/feature list) stating that bodies without Content-Length are inspected under a per-WAF read timeout, and that routes that stream request bodies (gRPC client/bidi streaming, slow uploads) need a `bypassAppsec` / `bypassModsec` rule (scopable with `host`/`path` plus a `headers: Content-Type` condition) or a higher timeout, linking `docs/how-to/streaming-request-bodies.md`.
2. NEW TEST REQUIRED: prove that, by omission of configuration, the plugin never reads a request body without bound. Through real `New()` + `ServeHTTP`, send a ~2 GB body generated lazily (no allocation of 2 GB; a reader that counts bytes consumed) and assert the plugin consumes at most `limit + 1` bytes before handing off to next. Cases: `appsecBodyLimit` omitted, `0`, `-1`; with Content-Length and without (chunked / h2); ModSec with `modsecBodyLimit` omitted (8 MiB, 413); AppSec and ModSec on the same router. Control case: an explicit limit larger than the body reads it whole. A full read of a huge body must only happen when the operator explicitly sets a huge limit.
3. Key names: a later ticket (G) will convert all timeouts to duration strings. For THIS ticket keep the PR's names (`appsecBodyReadTimeoutSeconds` / `modsecBodyReadTimeoutSeconds`) unless trivially convertible; G will rename them.
4. Release notes (in the PR body) must list the breaking changes: `appsecBodyLimit` 0/negative = 10 MiB; streaming routes need bypass or a higher timeout; failure actions no longer cover the client's body.

## Known interaction
Ticket E (EnableFullDuplex for bodies over the AppSec limit) must ship in the same release; do not implement it here.

## Out of scope
Full-duplex fix (E), timeouts as durations (G), other review items.
