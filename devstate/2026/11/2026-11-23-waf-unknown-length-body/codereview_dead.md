# Dead

1. [hard] Leftover production path — `pkg/admission/admission.go:140` — `Gate.BackingOff` lost its last production callers: this diff deleted the `c.gate.BackingOff()` checks in `appsec.Client.Query` (part.01) and `modsecurity.Client.Inspect` (part.04) with the unreadable-body drop branch; only tests call it now
   Fix: Delete `Gate.BackingOff`; tests read the gate state through the backoff log lines they already count
   Status: skipped
   Argument: outside diff; not applied unattended. `pkg/admission` is not in this diff; recorded as debt in `knowledge/debt/2026-11-23-admission-gate-backingoff-unused.md`.
   Note:
   ```
   grep -rn "BackingOff()" --include=*.go pkg plugin.go (non-test)
   pkg/admission/admission.go:140   definition only
   ```
