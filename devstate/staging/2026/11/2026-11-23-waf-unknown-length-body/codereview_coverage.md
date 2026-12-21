# Test coverage

1. [judgement] Edge case untested — `zzz_servehttp_body_read_bound_test.go:118` — the round-2 owner requirement lists `appsecBodyLimit` omitted, `0` and `-1`, each with and without Content-Length (chunked / h2); the table ran `0` only over HTTP/2 and `-1` only with Content-Length, so the `EffectiveAppsecBodyLimit` mapping was not proven for every body shape the requirement names
   Fix: Add `0` with Content-Length and HTTP/1.1 chunked, and `-1` with HTTP/1.1 chunked and HTTP/2, to the case table
   Status: done
   Argument: Added `appsec-zero-length`, `appsec-zero-http1-chunked`, `appsec-negative-http1-chunked` and `appsec-negative-http2`; all 14 subtests green natively (0.17 s total); the Yaegi run is measured by CI on the pushed head.
