# Nitpicks

1. [judgement] Symmetry — `pkg/configuration/appsec_header_namespace.go:22` — `routerRunsAppsec` trims `appsecInstanceName` while `plugin.go` `subscribes` tests the raw value, so a whitespace-only instance name subscribes (and strips) without the startup check running
   Fix: Use the same emptiness test in both predicates, or reject a whitespace-only instance name in `ValidateParams`
   Status: skipped
   Argument: judgement; degenerate config (a whitespace-only name never matches a published alias), no client value can reach AppSec through it, and the strip still runs.
