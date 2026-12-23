# Standards

1. [hard] Consume before produce — `pkg/configuration/lapi_decision_filters.go:93` — `isKnownLapiOrigin` loops over `knownLapiOrigins` by hand; `contains` in `pkg/configuration/configuration.go` already does that job
   Fix: Return `contains(knownLapiOrigins, origin)`
   Status: done
   Argument: `isKnownLapiOrigin` calls `contains`; the origin table tests pass.
