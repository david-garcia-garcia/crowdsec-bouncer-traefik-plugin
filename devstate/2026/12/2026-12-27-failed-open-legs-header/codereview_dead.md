# Dead

1. [judgement] Dead branch or constant — `pkg/lapi/client.go:383` — the nil-store half of the `StreamLoaded` condition is never false in production; only `pkg/lapi/zzz_stream_loaded_test.go:34` (`(&Client{}).StreamLoaded()`) exercises it
   Quote:
   ```go
   return c.decisionStore != nil && c.decisionStore.StreamReady() != 0
   ```
   Note:
   ```
   grep decisionStore pkg/lapi (non-test): New returns "decision store is required" on a nil store, sets the field once, and nothing clears it.
   grep StreamLoaded: one production caller, noteStreamMiss (pkg/bouncer/bouncer_serve_lapi.go:95), with a client from loadedLAPI. The method itself is live.
   Judgement: other Client methods (LookupRemediation, OriginName) carry the same defensive guard, so keeping it is a consistency choice.
   ```
   Fix: Return `c.decisionStore.StreamReady() != 0` and drop the zero-value Client assertion from the test, or keep the guard as the package idiom
   Status: skipped
   Argument: Judgement: the guard is the idiom of the package (`LookupRemediation`, `OriginName`).
