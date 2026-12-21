# Standards

1. [judgement] Background references incomplete — `docs/concepts.md:50` — the unknown-type paragraph lists the upstream and fork background (#402, #403, #198, #433) but not upstream PR #447, which introduced the configurable fallback this setting mirrors and differs from on `allow`
   Fix: Add upstream PR #447 to the background list with one clause on the `allow` difference, or skip with why
   Status: done
   Argument: Added upstream PR #447 ("configurable fallback; there `allow` is never stored, here it follows the fallback") to the background list in `docs/concepts.md`.
