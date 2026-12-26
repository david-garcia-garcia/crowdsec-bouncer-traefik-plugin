# A WAF backoff probe whose client leaves gives no verdict

IssueKey: 2026-12-24-appsec-inbound-cancel
Size: large
Action: note

## Why this follow-up
While a WAF leg is in backoff, the gate admits one real request per cooldown as a probe. The hop runs on the inbound request's context, so when the probe's client leaves, the call ends and nothing is reported. The gate keeps the probe as outstanding until its lease ends, one cooldown after the probe started (10 s by default), and only then admits another. ModSec behaves this way today (`pkg/modsecurity/inspect.go`); PR #285 gives AppSec the same behaviour (`pkg/appsec/query.go`).

Proposed fix: only the probe is detached from the client's cancel, for example with `context.WithoutCancel`, so it always ends in success or failure, bounded by the leg's HTTP timeout. Every other request still ends when its client leaves. The outcome must be reported to the gate before the client-disconnected check; otherwise a probe that times out after its client left is classified as a disconnect and is not counted.

## Why it was not taken
PR #285 is limited to ending the AppSec call when the client leaves. This changes the gate behaviour of both WAF legs.

## Risks
Each canceled probe extends the backoff by up to one cooldown. With the backoff action `passthrough`, requests go uninspected for that extra time. A client that sends and cancels requests during a backoff could take the probes and prolong it. This is read from the code, not reproduced.

## Context
- `admission.Ticket.probe` is unexported, so the legs need an accessor.
- `context.WithoutCancel` has not been checked under Yaegi v1 or v2.
- Rejected alternative: a `Release(permit)` in `backendbackoff` that frees the probe slot without a verdict. Clients leave because a hung backend is slow, so each cancel would start another probe that also hangs, and no failure would ever be recorded.
- Test when taken: trip the gate, cancel the probe's client, let the backend answer, and require the gate to close. One per leg.
- Both legs repeat the same admit, call, classify and report sequence. A shared hop in `pkg/wafhop` would hold this rule once.
