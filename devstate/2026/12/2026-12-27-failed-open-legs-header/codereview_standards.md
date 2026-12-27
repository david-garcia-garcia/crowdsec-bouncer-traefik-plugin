# Standards

1. [hard] Leave a trail — `pkg/bouncer/leg_binding.go:15` — `noteLegState` turns `legBinding.leg` into the public header member key, but the field comment (and the one at `pkg/bouncer/bouncer.go:99`) still describes only the trace attribute and the reclaim group name, so a rename there changes the header contract unannounced
   Fix: Extend the comment on `leg` to say it is also the member key of this leg in the verdict header (`noteLegState`)
   Status: done
   Argument: Comment on `leg` and on the binding table name the header key.
2. [judgement] Duplicated Code — `pkg/bouncer/zzz_leg_states_test.go:310` — `clientBodyErrorCases` spells the same four-field anonymous struct twice, as return type and as literal, so a new field must be added in both
   Fix: Declare one `clientBodyErrorCase` test type and return `[]clientBodyErrorCase`
   Status: done
   Argument: `clientBodyErrorCase` type.
