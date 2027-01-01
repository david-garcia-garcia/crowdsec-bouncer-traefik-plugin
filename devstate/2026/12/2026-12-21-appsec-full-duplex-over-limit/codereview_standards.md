# Standards

1. [hard] Fix the cause — `pkg/wafhop/body.go:109` — the Yaegi `http.NoBody` hazard is guarded only in the new predicate; the sibling assertion of `req.Body` to `*bufferedBody` in `bufferBody` still relies on every `ReadBody` caller checking `HasBody` first
   Quote:
   ```go
   if prior, ok := httpReq.Body.(*bufferedBody); ok && prior.complete && !prior.touched {
   ```
   Fix: Route every assertion of a request body to `*bufferedBody` through one helper that checks `HasBody` first, and prove `ReadBody` of `http.NoBody` under Yaegi
   Status: done
   Argument: 8d7f4fa7. Added `bufferedReplay` in `pkg/wafhop/body.go` (HasBody, then the assertion); `bufferBody` and `ReplayHasUnreadClientBody` both use it. Not reachable today (both `ReadBody` callers check `HasBody`), but `ReadBody` is exported. The Yaegi test now also runs `ReadBody` on `http.NoBody`: red on the previous head (panic), green now.
2. [hard] Leave a trail — `pkg/wafhop/body.go:166` — the comment, the devdocs Gotcha and the research note say the Yaegi assertion of `http.NoBody` reports ok and the field read panics; measured on yaegi v0.16.1, the assertion itself panics with `reflect: Field index out of bounds`
   Quote:
   ```go
   // HasBody first: under Yaegi v0.16, asserting http.NoBody to *bufferedBody reports ok, and reading
   // complete then panics.
   ```
   Fix: State the measured behaviour (the assertion panics instead of reporting false) in the code comment, `core_plugin_wafhop_shared-request.md`, the research note and design.md
   Status: done
   Argument: 8d7f4fa7. Code comment, devdocs Gotcha, research note and design.md now say the assertion panics instead of reporting false (re-measured on a throwaway yaegi v0.16.1 program: the panic is raised at the assertion line, with or without a field read).
