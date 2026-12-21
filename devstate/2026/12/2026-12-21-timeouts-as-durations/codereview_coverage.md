# Test coverage

1. [hard] Background timeout change unproven on AdoptTransport — `pkg/lapi/client_http.go` — no test showed that a `lapiStreamTimeout`-only change makes `fieldsDiffer` report a replace, nor that the `lapi transport replaced` INFO line carries both timeouts as duration strings (spec `core_plugin_lapi_connection`)
   Fix: Add a test that adopts a config differing only in `lapiStreamTimeout` and asserts `replaced` plus `httpTimeout` / `streamTimeout` duration strings in the log
   Status: done
   Argument: added `TestAdoptTransport_streamTimeoutChangeIsReplacedAndLogged` in `pkg/lapi/zzz_timeout_split_test.go`; mutation (drop `streamTimeout` from `fieldsDiffer`) fails it.
2. [judgement] Open with a changed stream timeout not exercised end to end — `pkg/lapi/zzz_session_test.go` — the "Stream timeout change Opens a new Client" scenario is proven through `OwnershipKey` (`TestOwnershipKey_LapiTimeoutsAreParsed`), not through two `Open` calls
   Fix: Add an `Open` pair differing only in `lapiStreamTimeout`
   Status: skipped
   Argument: `Open` keys reclaim on `OwnershipKey` alone, and `TestOpenStream_LapiOverrideAdoptsTimeout` already proves the Open-forks-on-key path for `lapiHttpTimeout`.
