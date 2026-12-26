# Spec

1. [wrong] A reload wait can outlast the reclaim grace — `pkg/lapi/session.go` — Traefik ends the previous holders before it builds the next configuration, so after `reclaimGraceSeconds` the previous routes lose their Redis store
   Fix: WARN when the wait is not below the grace, and document the limit
   Status: done
   Argument: WARN, spec scenario, design section and how-to section added.
2. [wrong] The docs said one limit per LAPI — `docs/how-to/wait-for-decisions-at-startup.md` — the limit is per middleware with `lapiEnabled`, even on the same LAPI
   Fix: Say so, and that the limits add up
   Status: done
   Argument: How-to and configuration reference corrected.
