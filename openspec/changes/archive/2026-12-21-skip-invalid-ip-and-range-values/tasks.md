# Tasks

## 1. Decision store

- [x] 1.1 `pkg/decisionstore/decision.go`: `IPCacheKey` returns empty for a value that is neither an address nor a /32 or /128 host CIDR (design D1). Update `zzz_ipcachekey_test.go`: `not-an-address`, `10.0.0.0/8`, `range-index`, `country:FR`, empty map to `""`; valid spellings unchanged. Verify: `go test ./pkg/decisionstore/ -run TestIPCacheKey`; mutation: restore the verbatim return, the test fails.
- [x] 1.2 `pkg/decisionstore/range.go`: exported `RangeUpsertCIDR` (host mapping then `net.ParseCIDR`), used by the `ApplyRangeIndex` upsert loop; removals unchanged (design D2). Test in `zzz_range_test.go`: an unparseable upsert leaves the index unchanged and a bare IP still becomes a host CIDR; adjust `TestRemoveRangeUnparseableIdenticalText` to seed the junk line directly. Verify: `go test ./pkg/decisionstore/ -run Range`; mutation: drop the ParseCIDR check, the new test fails.
- [x] 1.3 Backend contract (`zzz_backend_test.go`, memory and in-process RESP): `Ip:range-index` Put then Delete leaves a Range ban matching and `RangeIndex()` unchanged; `Ip:country:FR` captcha does not overwrite a Country FR ban. `realredis` (`zzz_e2e_realredis_test.go`): the `range-index` case against a real Redis/Dragonfly. Verify: `go test ./pkg/decisionstore/` and `go test -tags realredis ./pkg/decisionstore/ -run RealRedis` against a throwaway local container.

## 2. Stream ingest

- [x] 2.1 `pkg/lapi/client_decisions.go`: `streamPutItem` and `streamDeleteItem` log `handleStreamCache:invalidValue` at TRACE (scope, value) and return false when `SlotKey` is empty; `pkg/lapi/client_stream.go` Range New branch (`addRangeUpsert`) skips and logs when `RangeUpsertCIDR` is empty (design D3). Verify: `go build ./...`.
- [x] 2.2 `pkg/lapi` test: a stream poll with Ip `range-index`, Ip `not-an-address`, Range `not-a-cidr` New rows and an Ip `range-index` Deleted row next to a valid Range ban: the Range ban still matches, the invalid rows are not counted, and each has a TRACE `handleStreamCache:invalidValue` record. Also `zzz_origin_intern_test.go` now uses an address instead of the Ip value `k`. Verify: `go test ./pkg/lapi/ -run InvalidValue`; mutation: remove the `streamDeleteItem` guard, the Deleted count check fails.
