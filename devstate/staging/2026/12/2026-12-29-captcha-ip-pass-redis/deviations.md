# Deviations

- [x] taken  the rate limit reads only the cookie before it counts
  Asked: a request from the same IP passes the captcha without the cookie.
  Instead: it passes, but `captcha` buckets keep counting a client that has only the pass by IP.
  Owner: `pkg/bouncer/bouncer_serve_ratelimit.go`
  Why: looking up the pass before counting would add one Redis call to every request of a policy with a `captcha` bucket.
  By: explore
  Requester: not asked
