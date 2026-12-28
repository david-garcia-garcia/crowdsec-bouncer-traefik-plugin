# Spec

1. [wrong] Rate limit reports a disconnected client as failure — `pkg/bouncer/bouncer_serve_ratelimit.go:89` — "Leg values in the verdict header" (`specs/core_plugin_middleware_bouncer/spec.md:75`) says the member SHALL be missing when the client's connection failed before the leg had a verdict; with `rateLimitSyncRate: 0`, a canceled request context makes `Take` return `context canceled` and the header is `a=pass,lapi=ok,ratelimit=failure`
   Fix: Note no state when the counter error comes from the canceled request context (`context.Canceled` on the error or on `req.Context()`), keep the failure action as it is, and add that row to `TestLegStates_rateLimit`
   Status: done
   Argument: Settled in the change spec and the docs, not in the code: the member is missing only for a body or connection that failed before AppSec or ModSec had a verdict, and a take ended by a client that left is `failure`, in line with the existing `r=ratelimit-failure`. Omitting the key would hide a check that gave no verdict.
2. [wrong] AppSec failure hint names one cause only — `docs/how-to/verdict-in-access-logs.md:138` — the page says `appsec=failure` with `a=ban` and AppSec running is a 403 without a readable action; the spec scenario "AppSec gives no verdict" (`specs/core_plugin_middleware_bouncer/spec.md:122`) and the code give the same value for a 401 (wrong `appsecKey`), a 500, or an unexpected status with failure action `ban`
   Fix: List those causes in the bullet, or limit it to routers whose failure action is `passthrough`
   Status: done
   Argument: The bullet lists 401, 500, unexpected status and the unreadable 403.
