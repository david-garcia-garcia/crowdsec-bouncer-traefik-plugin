# Standards

1. [judgement] Metrics push without a token — `pkg/lapi/client.go` — in `alone` with a wait, the push at construct races the first poll's CAPI login and can go out with an empty key
   Fix: Skip that immediate push while a startup wait is open in `alone`
   Status: done
   Argument: `New` skips it; the metrics timer sends the next one.
