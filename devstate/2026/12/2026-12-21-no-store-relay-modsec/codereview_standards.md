# Standards

1. [judgement] Duplicated Code — `pkg/modsecurity/inspect.go:108` — the literal `"no-cache, no-store"` now sits in `pkg/bouncer` (ban and AppSec relay), `pkg/captcha` (three writers) and `pkg/modsecurity` (block copy), with no shared constant
   Quote:
      ```go
      dst.Set("Cache-Control", "no-cache, no-store")
      ```
   Fix: Optionally give the value one owner (a constant in a package all three already import) and use it in every writer
   Status: skipped
   Argument: Judgement. The two new writers match the four existing ones byte for byte and the spec deltas pin the exact value; a shared constant would edit captcha and ban writers this change does not touch (Bound the ask). Possible follow-up, not applied.
