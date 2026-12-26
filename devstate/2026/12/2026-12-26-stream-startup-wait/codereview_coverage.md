# Test coverage

1. [hard] The `alone` test passed without the behavior it names — `pkg/lapi/zzz_startup_wait_test.go` — a constructor login also gives one login hit
   Fix: Make the login hang and assert that Open returns at the limit
   Status: done
   Argument: `TestOpen_aloneHangingLoginIsInsideTheLimit`.
2. [judgement] A 20 ms deadline can fire early on a slow runner — `pkg/lapi/zzz_startup_wait_test.go` — `TestStartupWait_firstEndWins`
   Fix: Use a one-hour deadline and fire it after the end
   Status: done
   Argument: The test resets the timer to 0 after `end`.
