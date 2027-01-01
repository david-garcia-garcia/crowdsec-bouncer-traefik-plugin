# Scope

1. [judgement] Extra TRACE on header-scope skips — `pkg/lapi/client_decisions.go:storableValue` — the TRACE `handleStreamCache:invalidValue` also fires for a header-scope value with no slot key (for example Country `XX`), which the ticket did not name; before it was skipped silently
   Fix: Limit the log to Ip scope, or keep one seam for every value without a slot key
   Status: skipped
   Argument: judgement; one seam for every stream value without a slot key keeps Ip and header scopes symmetric, and the record is TRACE only (off by default).
