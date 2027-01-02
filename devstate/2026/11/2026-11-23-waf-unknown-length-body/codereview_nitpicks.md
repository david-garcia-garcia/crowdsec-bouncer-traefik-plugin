# Nitpicks

1. [hard] Name for the scope — `zzz_servehttp_body_read_bound_test.go:136` — the round-2 bound test names its case `tc` (a placeholder) in `TestServeHTTP_BodyReadBound`, `boundTestConfig` and `assertBodyReadBound`, while the sibling table test this PR adds in `pkg/configuration/zzz_waf_body_test.go` names its case for the role (`bodyLimitCase`)
   Fix: Rename `tc` to the role, for example `boundCase`, in the three units
   Status: done
   Argument: Renamed `tc` to `boundCase` in all three units (29 sites); vet clean, test green.
2. [judgement] Linear coding — `pkg/wafhop/body.go:125` — `bufferBody` does three jobs in one body (reuse an earlier buffer, read under the deadline, put the replay back); the deadline read is inline and `buf.ReadFrom(reader)` appears in both branches
   Fix: Move the deadline read into a helper such as `readWithinDeadline(buf, reader, src, ctrl, timeout) (timedOut bool, err error)`, keeping it Yaegi-safe
   Status: skipped
   Argument: Judgement: the inline timer block is the shape measured under Yaegi v0.16.1 (deviations row 3); moving it re-opens that risk for readability only.
3. [judgement] Clear conditions — `pkg/wafhop/body.go:155` — `if ctrl == nil || ctrl.SetReadDeadline(time.Now()) != nil { _ = body.Close() }` hides the main action inside a negated short-circuit
   Fix: `if ctrl != nil && ctrl.SetReadDeadline(time.Now()) == nil { return }` then `_ = body.Close()`
   Status: skipped
   Argument: Judgement: behaviour-neutral style on the Yaegi-measured timer callback.
4. [judgement] Linear coding — `pkg/appsec/query.go:259` — `newAppsecBodyRequest` is a `switch` with one `case` plus `default`, so the POST main path is nested and the headers-only GET sits at the bottom
   Fix: Guard clause for the bodyless GET, then the POST path at the left margin
   Status: skipped
   Argument: Judgement: behaviour-neutral restructure; the switch reads correctly and the diff stays minimal.
5. [judgement] Symmetry and consistency — `pkg/bouncer/bouncer_serve_waf.go:45` — `handleBodyReadTimeoutServeHTTP` takes `leg` plus a matching `warning`, unlike its siblings that take `leg` only, so callers must keep the pair in step
   Fix: Choose the warning from `leg` inside the helper, or record why both are passed
   Status: skipped
   Argument: Judgement: the pairing is explicit at the two call sites and each message constant names its leg.
6. [judgement] Clear conditions — `tests/e2e/real/TestUtils.ps1:366` — `Invoke-H2cUnknownLengthRequest` uses `$answeredMs = -1` as a "not measured" sentinel and tests `-lt 0`
   Fix: Name the case with a boolean (`$answeredDuringStall`)
   Status: skipped
   Argument: Judgement: e2e helper style; the h2c cases pass in CI as written.
