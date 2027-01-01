# Dead

1. [judgement] Unreachable fallback — `pkg/modsecurity/client_http.go:12` — `newHTTPClient` still maps a timeout of 0 or less to 10 seconds; `ValidateParams` and `ModsecHTTPTimeoutDuration` now reject such values before it is called
   Fix: Drop the fallback and let the parsed duration through as is
   Status: skipped
   Argument: kept as a guard for direct callers; the fallback predates this change (it covered `modsecHttpTimeoutSeconds` 0 the same way) and costs one comparison.
