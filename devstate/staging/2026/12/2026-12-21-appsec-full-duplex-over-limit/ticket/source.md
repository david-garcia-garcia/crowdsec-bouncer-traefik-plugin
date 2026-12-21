# Forward the whole request body to the backend when AppSec read only part of it

## Upstream origin
- Upstream PR: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/467 (commit 722ae719, "forward the whole request body after the AppSec read")
- Upstream issue: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/466
- The delivery card MUST cite both links.

## Problem (reproduced 2026-12-20)
When AppSec truncates the body at `appsecBodyLimit`, `wafhop` replays `io.MultiReader(buffer, originalBody)` to next (`pkg/wafhop/body.go` bufferBody). On HTTP/1.x, once the handler starts writing the response while the request body is unread, net/http drains/closes the original body; a backend that answers while it reads (echo, traefik/whoami, streaming endpoints) receives a silently truncated body.

Reproduction (Go 1.25.6, throwaway test, not committed; net/http HTTP/1.1 server -> real `wafhop.ReadBody(req, 1 MiB, TruncateAtLimit)` -> `httputil.ReverseProxy` -> echo backend; 10 requests per size):
| Scenario | 512 KiB | 1 MiB (= limit) | 1 MiB + 100 KiB | 3 MiB |
| no plugin | 6/10 truncated | 0/10 | 0/10 | 0/10 |
| fork AppSec read | 0/10 | 0/10 | 10/10 truncated | 10/10 truncated |
| fork read + EnableFullDuplex | 0/10 | 0/10 | 0/10 | 0/10 |
The probe source is at C:\Users\DavidGarcíaGarcía\AppData\Local\Temp\claude\s\846894067106\scratchpad\zzz_probe_fullbody_test.go (adapt it into a permanent test).
Under/at the limit the fork already serves only from its buffer (better than upstream before #467). ModSec is not affected (RejectOverLimit answers 413 over its limit).

## Owner decision (2026-12-20)
1. Before calling next, when the AppSec read left part of the body unread (replay not complete), call `http.NewResponseController(rw).EnableFullDuplex()`; expose "complete" from `wafhop` as needed. On error: debug log only.
2. Permanent unit test from the reproduction (HTTP/1.1 proxy + echo backend; sizes limit/2, limit, limit+100 KiB, 3x limit; add a chunked case) asserting the backend echoes every byte.
3. Real e2e case: an echo backend behind Traefik with a body larger than `appsecBodyLimit`, proving it works behind Traefik's ResponseWriter wrappers (EnableFullDuplex needs Unwrap support; this is unverified).
4. Separate PR from #237 but same release (#237 makes `appsecBodyLimit: 0` = 10 MiB, sending today's "no limit" users onto this path).

## Out of scope
Other review items.
