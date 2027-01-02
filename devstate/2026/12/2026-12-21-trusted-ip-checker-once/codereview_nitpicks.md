# Nitpicks

1. [judgement] Name — `pkg/configuration/configuration.go:600` — `validateParamsBeforeTrustedIPs` / `validateParamsAfterTrustedIPs` are named by position in `ValidateParams`, not by what they check
   Fix: Name each by its job (request-policy checks, connection and leg checks)
   Status: skipped
   Argument: judgement; the split exists only to keep the validation order around the trusted-IP build, and the doc comment of each says so.
