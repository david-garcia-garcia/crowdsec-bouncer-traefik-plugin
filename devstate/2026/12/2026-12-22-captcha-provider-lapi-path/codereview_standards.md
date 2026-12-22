# Standards

1. [hard] Leave a trail — `pkg/lapi/client.go:113` — the new path block in `Prepare` has no one-line comment that says what it does
   Fix: Add a one-line comment that introduces the block
   Status: done
   Argument: comment added above the block.
2. [hard] Ground every claim — `openspec/changes/reject-captcha-without-provider-and-normalise-lapi-path/design.md:21` — the risk list says no working config changes identity, but an explicit empty `lapiPath` reached LAPI and changes identity
   Fix: Name that case in Risks / Trade-offs
   Status: done
   Argument: trade-off added to design.md; the delivery Operators line names it too.
