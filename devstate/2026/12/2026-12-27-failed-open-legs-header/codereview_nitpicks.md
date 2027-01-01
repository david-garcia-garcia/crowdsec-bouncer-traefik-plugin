# Nitpicks

1. [hard] Name for the scope — `pkg/bouncer/remediation_header.go:133` — `setPassHeader` acts only with leg states on, but the name drops that clause; its sibling `setLegStatesErrorHeader` has the same guard and says it. The bare calls in `ServeHTTP` read as if every passed request got `a=pass`
   Fix: Rename to `setLegStatesPassHeader`, in the two `ServeHTTP` calls, the tests, and any doc that names it
   Status: done
   Argument: Renamed in code, tests and devdoc.
2. [hard] Symmetry and consistency — `pkg/bouncer/bouncer_serve_lapi.go:81` — the live-lookup blocked branch notes the state before its trace; the sibling cache-hit branch (lines 46-47) and the other branches of the method that log do it after
   Quote:
   ```
   b.noteLegState(rw, &b.lapiLeg, legStateBlocked)
   logger.Trace(b.log, "serveLAPI:LiveLookup", appendScopesGroup([]any{"ip", req.IPAddrString(), "isBanned", kind}, scopes)...)
   return b.remediateUnderActionRules(rw, req, match, kind, origin)
   ```
   Fix: Move `noteLegState` below the trace, directly before the return
   Status: done
   Argument: State noted after the trace.
3. [hard] Name for the scope — `tests/e2e/real/waf_backoff.Tests.ps1:211` — `Wait-HealthyLegs` first starts both flaky containers and then waits; the name drops the start, which `BeforeEach` relies on after an outage test
   Fix: Rename to `Start-LegContainersAndWaitHealthy`, in `BeforeEach` too
   Status: done
   Argument: Renamed.
4. [hard] Name for the scope — `tests/e2e/real/waf_backoff.Tests.ps1:226` — parameter `$Used` of `Assert-FailureThenBackoff` does not say what was used; a comment has to define it as the failures the outage has already spent
   Fix: Rename to `$SpentFailures`, in the loop and the two calls, and drop the comment line that defines it
   Status: done
   Argument: Renamed; comment line dropped.
