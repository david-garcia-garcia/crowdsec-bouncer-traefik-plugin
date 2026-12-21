# Security

1. [judgement] Fail-open on deny — `pkg/appsec/client.go:61` — an operator who set `appsecBodyLimit: 0` to have AppSec see the whole body now gets the 10 MiB cap with no runtime signal, so a client that pads a POST/PUT/PATCH/DELETE body past 10 MiB gets its tail to origin uninspected (`TruncateAtLimit`); source is the client body, reach depends on that operator config, and the cap is the owner-approved breaking decision
   Fix: Log one WARN at `Prepare`/`New` when the configured `appsecBodyLimit` is 0 or negative, naming the effective 10485760 cap
   Status: skipped
   Argument: Judgement: approved breaking change; it is carried by the release notes (card Operators `Breaking:` line) and `docs/configuration.md` states the present rule. A startup WARN is new behaviour beyond the ask.
2. [judgement] Client-controlled trust — `pkg/wafhop/body.go:155` — when `ctrl.SetReadDeadline` fails (a writer chain without `Unwrap`, e.g. an older Traefik per the research note), the `body.Close()` fallback cannot cut an HTTP/1.1 chunked read, so a stalled chunked body is held until Traefik's entry point `readTimeout` instead of the leg's timeout and nothing records it; still fails closed (400 once the read returns) and is no worse than master, which read HTTP/1.1 chunked bodies with no deadline
   Fix: When `SetReadDeadline` errors on a `ProtoMajor == 1` request, log a debounced WARN that the body read timeout cannot be enforced
   Status: skipped
   Argument: Judgement: no regression versus master, the request is still answered 400, and on Traefik v3.7.19 the HTTP/1.1 cut is measured in the mock e2e (`tests/e2e/mock/scenarios/appsec/run.sh` h1-stall, 1500..3500 ms).
