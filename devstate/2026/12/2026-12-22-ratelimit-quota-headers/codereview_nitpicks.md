# Nitpicks

1. [hard] Name for the scope — `pkg/ratelimit/zzz_charge_quota_test.go:50` — in `TestCharge_oneBucketSuppliesTheQuota` the local `header` holds a `BucketRule`, not a header; at line 108 `[]BucketRule{header, ...}` hides that it is the bucket skipped for a missing key value
   Fix: Rename the local to `headerKeyedBucket` at its definition, its `Key` assignment, and its use in the table
   Status: done
   Argument: renamed to `headerKeyedBucket` at its three uses, aabb3a96
2. [hard] Name for the scope — `pkg/ratelimit/zzz_charge_quota_test.go:139` — in `TestCharge_quotaRoundsPeriodAndResetUp` the case field `counter` is the unrounded duration, while the local `counter` in the same body is the `Counter` built from it
   Quote:
   ```
   counter := scriptedTestCounter{"per-ip": {Allowed: allowed, Limit: 5, Period: tc.counter, Reset: tc.counter}}
   ```
   Fix: Rename the case field to `unrounded` and use `tc.unrounded` in the scripted Status and the failure message
   Status: done
   Argument: renamed to `unrounded`, also in the failure message, aabb3a96
