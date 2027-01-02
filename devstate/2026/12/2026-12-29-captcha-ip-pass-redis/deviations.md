# Deviations

- [x] taken  in mode `ip` the rate limit reads the pass only after a `captcha` bucket is over its limit
  Asked: a request from the same IP passes the captcha without a cookie.
  Instead: it passes, and `captcha` buckets keep counting it.
  Owner: `pkg/bouncer/bouncer_serve_ratelimit.go`
  Why: a lookup before counting would add one Redis call to every request of a policy with a `captcha` bucket.
  By: explore
  Requester: not asked
