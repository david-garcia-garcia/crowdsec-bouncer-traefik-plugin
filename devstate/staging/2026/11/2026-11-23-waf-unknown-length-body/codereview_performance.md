# Performance

1. [judgement] Slice or map grown from an unbounded input — `pkg/wafhop/body.go:120` — a body without Content-Length skips `Grow`, so `buf.ReadFrom` walks the `bytes.Buffer` doubling ladder; the limit+1 probe at the defaults ends near 16 MiB of capacity per leg, held up to that leg's read timeout. What grows: heap per concurrent upload without Content-Length; bounded per request by the limit and the 30 s timeout
   Fix: When ContentLength < 0, cap buffer growth at limit+1 instead of free doubling
   Status: skipped
   Argument: Judgement: bounded per request by the leg limit and the read timeout; the same doubling already applied to HTTP/1.1 chunked bodies on master.
2. [judgement] Second leg copies a prefix the first leg already holds — `pkg/wafhop/body.go:109` — reuse covers only a complete prior body; when AppSec's buffer is over its limit, ModSec re-reads limit+1 bytes out of AppSec's data into a second buffer only to answer 413 (about 32 MiB peak per request at defaults). What grows: heap per concurrent oversize upload; bounded per request
   Fix: Return an untouched prior's data as is when len(prior.data) > limit, so ReadBody truncates or rejects without a second copy
   Status: skipped
   Argument: Judgement: bounded per request and the same shape already existed for bodies with Content-Length; changing reuse semantics is beyond the ask.
