# Performance

1. [judgement] Page held per blocked client — `pkg/modsecurity/inspect.go` — the block page stays in memory until the client has read it, at most 1 MiB for each; measured heap in use with 140 stalled clients and a 0.86 MB page is 205 MiB against 95 MiB when streaming
   Fix: Bound how long a client may take to read the page
   Status: skipped
   Argument: a write deadline is a separate change; AppSec has the same cost
