# Test coverage

1. [judgement] Untested fallback — `pkg/ip/checker.go:51` — `entryError` wraps the whole error when no `*net.ParseError` is found; no test reaches that branch
   Fix: Add a test that feeds `entryError` a plain error and checks it is wrapped unchanged
   Status: skipped
   Argument: judgement; `net.ParseCIDR` returns only `*net.ParseError`, so the branch is a guard for a future `iplookup` change; the visible behaviour is the plain wrap.
