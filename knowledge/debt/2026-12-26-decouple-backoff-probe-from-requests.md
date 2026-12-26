# Decouple the backoff recovery probe from visitor requests

IssueKey: 2026-12-26-waf-queue-drop-left-clients
Size: large
Action: note

## Why this follow-up
After a cooldown, the first visitor request that arrives becomes the probe: it calls the backend while the others still get the leg's backoff action. So the recovery check depends on that request and its client:

- The probe needs an exception to the rule that a client that leaves takes its call out of the WAF queue (`admission.Ticket.QueueContext`). Dropped, it would report nothing and the leg would stay in backoff for one more period.
- One visitor per cooldown can wait up to the HTTP timeout of a backend that is still down.
- Without traffic nothing checks the backend, so the first request after an outage always pays for the check.

## Why it was not taken
The exception is one small method, covered by a test on each leg. An independent probe is a larger design, with its own goroutine and its own request per backend.

## Risks
- A synthetic request can succeed on a backend that still fails on real traffic. An overloaded WAF may answer a trivial GET and time out on the rest, so the backoff would end too early and open again.
- The goroutine must start and stop with the shared leg instance, across configuration reloads and under Yaegi. A leak keeps calling the backend.
- Without a rule to stop, each Traefik instance keeps calling a backend that nobody uses.

## Context
Current: `backendbackoff.Gate.Allow` (`traefik-middleware-utilities`) hands the probe to a caller, and `pkg/admission` wraps it for AppSec, ModSec, LAPI live/none and the rate limiter. `Ticket.QueueContext` is used by `pkg/appsec/query.go` and `pkg/modsecurity/inspect.go`.
Proposed: explore a probe that the leg instance sends itself after a trip and that stops when the backend recovers or the instance closes. Decide first what request proves recovery on each backend, and whether recovery should then be gradual. The gate part belongs in `traefik-middleware-utilities`, not in a copy here.
