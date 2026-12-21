# Test coverage

1. [judgement] Happy path only — `tests/e2e/real/appsec_full_duplex.Tests.ps1:73` — the chunked e2e case sets `TransferEncodingChunked` but never checks that the request reached Traefik chunked; the unit test proves the chunked row through the plugin, the e2e only assumes the .NET client framing
   Fix: Optionally assert chunked framing at the origin (for example an echo header from `stream-echo.py`), or keep the unit row as the proof
   Status: skipped
   Argument: Judgement. The root unit test proves the chunked row through `New` and `ServeHTTP` natively and under Yaegi; an origin-side framing assertion would add test surface for a framing the .NET client documents for `TransferEncodingChunked`. Not verified in this review.
