# Devdocs impact
change: rate-limit-quota-headers

## Units
- Quota — pattern — `pkg/ratelimit/charge.go` (`Quota`, `Verdict.Quota`), written by `writeQuotaHeaders` in `pkg/bouncer/bouncer_serve_ratelimit.go`
- Rate-limit Client policy — subsystem — `pkg/ratelimit/client.go` (`Policy.QuotaHeaders`, setting `rateLimitQuotaHeaders`)
- Real-stack rate-limit cases — pattern — `tests/e2e/real/rate_limit.Tests.ps1`, `tests/e2e/real/config/dynamic/rate-limit.yml`

## Findings
- [x] stale-usage  Quota — `core_plugin_ratelimit` said a later AppSec or ModSec answer carries the headers, not that a header of the same name from the WAF replaces them
- [x] stale-usage  Rate-limit Client policy — `core_plugin_middleware` listed what travels on the owner's Client without the quota-headers switch
- [x] stale-usage  Real-stack rate-limit cases — `build_e2e_real` did not say which routers send the quota headers or how a case asserts them

Language: no gap. **Quota** and the policy's quota-headers switch are in `core_plugin_ratelimit`.
