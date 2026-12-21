# Design

## Context

See `proposal.md` (Why). The read path from round 1 does not change. `wafhop.bufferBody` reads through `io.LimitReader(src, limit+1)` except at `math.MaxInt64`, and calls `buf.Grow` only when `0 < ContentLength <= limit` (`pkg/wafhop/body.go`). "Omitted" means the value `CreateConfig()` sets, because Traefik decodes the YAML onto it (`plugin.go` `CreateConfig`). That is `DefaultAppsecBodyLimit` 10485760 and `DefaultModsecBodyLimit` 8388608. `0` / `-1` go through `configuration.EffectiveAppsecBodyLimit`. Leg order is LAPI → rate limit → AppSec → ModSec → `next` (`pkg/bouncer/bouncer.go`).

A throw-away probe (explore.md, Concepts › "Round 2: bound test probe") measured every case natively in 0.12 s in total. Its numbers are the expected values below.

Yaegi v0.16.1 runs the root package in CI (`make yaegi_test` → `yaegi test -v .`; `.github/workflows/main.yml` step "Run tests with Yaegi"). Local `yaegi test` needs the CI GOPATH layout, so CI on this branch measures the Yaegi run.

## Goals / Non-Goals

**Goals:**
- Prove the requirement "A request body is read to at most the largest WAF limit plus one byte" (`specs/core_plugin_wafhop_shared-request`) through the real `New` + `ServeHTTP` path, natively and under Yaegi.
- Keep the test fast (well under a second per case) and its memory flat (no 2 GiB allocation).

**Non-Goals:**
- No production code change. The test proves code that already ships on this branch.
- No `math.MaxInt64` case: `pkg/wafhop/zzz_body_test.go` already unit-tests that branch.
- No real network transfer of 2 GiB.

## Decisions

- **D1. One root-package test file**, `zzz_servehttp_body_read_bound_test.go`, package `crowdsec_bouncer_traefik_plugin`, next to `zzz_servehttp_appsec_body_read_test.go`. Rejected: a `pkg/wafhop` unit test. The requirement names `New` + `ServeHTTP`, and only that path proves the `CreateConfig` defaults and `EffectiveAppsecBodyLimit` reach the read. Rejected: a `pkg/yaegitest` twin. The root package already runs under `yaegi test` in CI.
- **D2. Counting body.** It is a type with `Read` that copies from one fixed 64 KiB chunk with the builtin `copy` (no per-byte loop, so Yaegi stays fast), a running `read int64` counter, a `total` of 2 GiB (`int64(2) << 30`), and a no-op `Close`. It never allocates the total. Rejected: a real 2 GiB transfer, or a body held in memory. The counter proves the same bound and costs no CI time or memory.
- **D3. Config starts from `CreateConfig()`**, and each case sets only its own keys. Rejected: `getTestConfig()` (`zzz_bouncer_logging_test.go`). It is hand-built, so its zero `AppsecBodyLimit` would test `0`, not "omitted". LAPI uses the `liveLAPI` stub (`zzz_plugin_test.go`) in `live` mode with nothing banned, or is off as in `cfgModsecOwnerAt` (`zzz_modsec_plugin_test.go`). Each case gets a distinct middleware name and a distinct `modsecInstanceName`, so no leg is reclaimed across cases. `reclaim.ResetForTestWith(0)` runs at the start and `reclaim.ResetForTest()` in `t.Cleanup`.
- **D4. WAF stubs drain.** AppSec and ModSec are `httptest.Server`s that `io.Copy(io.Discard, r.Body)` and answer 200. The AppSec stub records the byte count it received. Each AppSec case asserts that count equals the effective limit, so a short forward cannot turn into a failure-action pass that still reaches `next`.
- **D5. Two readings per case.** `next` stores the counter on entry and does not read the body. The test also reads the counter after `ServeHTTP`. Both are asserted against the bound. With AppSec alone, the bytes past the limit stay unread because `next` does not read them.
- **D6. Request shape.** `reqForIP` (`zzz_plugin_test.go`) with `Method = POST`, `Body` = the counting body, `ContentLength` = 2 GiB or `-1`, `ProtoMajor` 1 or 2 (`-1` with 1 is HTTP/1.1 chunked). `httptest.NewRecorder()` is the writer, so the read-deadline controller falls back to `Body.Close`. That path is fine here because the body never stalls.
- **D7. Cases and expected values** (the probe's numbers). AppSec omitted × {2 GiB length, -1/HTTP 1, -1/HTTP 2}: 200, `next` called, ≤ 10485761. AppSec `0` (-1/HTTP 2) and `-1` (2 GiB length): same. ModSec omitted × {-1/HTTP 2, 2 GiB length}: 413, `next` not called, ≤ 8388609. Both legs omitted (-1/HTTP 2): 413, ≤ 10485761. Both legs with `appsecBodyLimit: 1048576` (-1/HTTP 2): 413, ≤ 8388609. Control `appsecBodyLimit: 67108864` with a 33554432-byte body and length: 200, counter = 33554432. The bound is `max(appsecLimit, modsecLimit) + 1` because the second leg reads the first leg's restored prefix before it reads the client (spec requirement).
- **D8. Yaegi-safe shape.** Close servers through a closure in `t.Cleanup` (pattern `zzz_modsec_plugin_test.go`). No `select`, no goroutine of the test's own, no `sync/atomic` generic types. Cases are a table driven by `t.Run`.

## Risks / Trade-offs

- [Risk] The Yaegi run is slower than native and could breach the CI step timeout. → The 64 KiB `copy` per `Read` keeps the call count at about 160 per AppSec case (10 MiB / 64 KiB). Implement reads the step time from this branch's CI run and records it on explore.md (first open question, `By: implement`).
- [Risk] A future change to the default limits breaks hard-coded numbers. → The test computes expected values from `configuration.DefaultAppsecBodyLimit` / `DefaultModsecBodyLimit`, not literals.
- [Trade-off] The recorder writer never exercises the HTTP/1.1 deadline cut. That is out of scope here; round 1 tests cover it with real `httptest` servers.
