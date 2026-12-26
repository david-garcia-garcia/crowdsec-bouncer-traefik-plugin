# AppSec and ModSec each write their own backend hop

IssueKey: 2026-12-24-appsec-inbound-cancel
Size: large
Action: note

## Why this follow-up
`appsec.Client.Query` (`pkg/appsec/query.go`) and `modsecurity.Client.Inspect` (`pkg/modsecurity/inspect.go`) repeat the same sequence: ask the gate for admission, call the backend, tell a client that left from a backend failure, report the outcome to the gate. The copies drifted: ModSec ran its call on the inbound request's context and AppSec did not, which PR #285 fixes.

Proposed change: one hop in `pkg/wafhop` that takes the inbound request and the prepared backend request, and
- asks the gate for admission;
- always runs the call on the inbound context;
- returns distinct outcomes for client disconnected, backoff skip and backend unavailable;
- gives the leg one way to report the outcome and to read the response body, with a cancel during that read classified as a client disconnect.

Two more asymmetries to settle with it:
- **Failure action:** AppSec applies it inside `Query` (`resultForFailureAction`) and again in the bouncer when no client is published (`applyAppsecFailureAction`). ModSec returns `ErrUnavailable` and only the bouncer applies the action. The ModSec shape is the candidate for both.
- **Unavailable log:** ModSec debounces its ERROR line. AppSec logs `appsecQuery:unreachable` once per failed request until the gate trips, or on every one when backoff is off.

## Why it was not taken
PR #285 is limited to ending the AppSec call when the client leaves. This refactor touches the request path of both WAF legs.

## Risks
Until it lands, a fix to the hop in one leg can miss the other. With backoff off, an AppSec outage writes one ERROR line per request.

## Context
- Branch `2026-12-25-shared-waf-response` (not on master on 2026-12-26) already shares the response side: `wafhop.ReadResponseBody` and `wafhop.ReleaseResponse`. Build the hop on top of it. What it does not share is admission, the call itself, and classifying and reporting the outcome.
- `TestServeHTTP_clientLeavingEndsTheWafCall` (`pkg/bouncer/zzz_waf_symmetry_test.go`, added on the PR #285 branch) holds both legs to the cancel rule and should pass unchanged after the refactor.
- Protocol differences stay in each leg:
  - Verdict: AppSec reads status and JSON; ModSec reads the status and relays the block page.
  - Backend health: AppSec counts a 401 as healthy and any other status except 200 and 403 as a failure; ModSec counts only 5xx as a failure.
  - Body over the limit: AppSec truncates it; ModSec answers 413.
- Extract the hop with no behaviour change first. The two asymmetries change behaviour or logs, so they are separate steps.
- `2026-12-26-waf-canceled-probe-extends-backoff` builds on this: with a shared hop, its probe rule is written once.
