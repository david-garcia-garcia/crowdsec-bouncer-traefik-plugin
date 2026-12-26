## Context

`pkg/wafhop` holds the request-side rules both WAF legs share. On the response side the legs follow different rules: AppSec reads whole, then writes; ModSec streams.

## Decisions

1. **Shared: read and release.** `wafhop.ReadResponseBody(res)` reads the whole body up to `ResponseBodyLimit` (1 MiB); over it, `ErrResponseTooLarge`; any other error is returned as is, so each leg classifies it. `wafhop.ReleaseResponse(res)` drains at most 256 KiB and closes. Each leg defers it right after the call, so it covers every status and always runs before the bouncer writes.
2. **`Inspect` returns `*modsecurity.Block`**: status, headers and page, all in memory. There is nothing left for the caller to close.
3. **Not shared: the write.** `handleAppsecResponseServeHTTP` and `modsecurity.WriteBlock` keep the same steps in the same order. AppSec also has cookies, a `Content-Type` default and a status clamp, and its remediation header wins over the envelope's; on ModSec the sidecar's header wins, by spec. One function would need a flag for each difference.
4. **A block without a usable page is still a block.** `Inspect` returns `ErrBlockPageUnusable` when the page is over the cap or its read fails. The bouncer answers with the ban page, reason `MODSEC`, header `a=ban,r=modsec`, metrics origin `modsec`. The failure action does not apply: the sidecar's status is the verdict, and `passthrough`, the default, would let through a request CRS blocked. AppSec applies it on a broken body because its verdict is in the body.
5. **Gate.** The sidecar's status arrived, so the gate records success, as today. An AppSec response over the cap also records success: the listener answered.
6. **`Content-Length`.** Set from the page when the response may carry one. On HEAD and 304 the WAF's own value stays.

## Risks

- A block page over 1 MiB is no longer delivered.
- The page is in memory until the client has it: at most 1 MiB for each block being written, as for AppSec.
- Open pull requests #285 and #286, and the write-deadline change, edit the same files. The overlaps are small and textual.
