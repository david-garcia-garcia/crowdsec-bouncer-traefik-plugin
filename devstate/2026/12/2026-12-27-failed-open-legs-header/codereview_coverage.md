# Test coverage

1. [judgement] Edge case untested — `pkg/bouncer/bouncer.go:119` — the setting on without a header name: no `LegStates` test fails when the header-name guard is removed
   Quote:
   ```
   legStatesInHeader: config.BouncerRemediationHeadersLegStates && config.BouncerRemediationHeadersCustomName != "",

   pkg/bouncer/zzz_leg_states_fixture_test.go, runLegStatesCase:
   noName := newLegStatesFixture(t, testCase, legStatesNoName()).serve(t, testCase)
   assertSameOtherHeaders(t, mode, answer.header, on.header)
   ```
   Note:
   ```
   With the guard removed, next receives map["":["a=pass,lapi=ok,ratelimit=ok,appsec=ok,modsec=ok"]].
   assertSameOtherHeaders renders with http.Header.Write, which drops an invalid name, so the case stays green.
   Judgement: over HTTP/1.1 the bytes sent are the same with and without the guard, because net/http drops the empty name too.
   ```
   Fix: In `runLegStatesCase`, assert that the headers of the no-name answer have no entry under the empty name
   Status: done
   Argument: `runLegStatesCase` fails on a header with an empty name.
