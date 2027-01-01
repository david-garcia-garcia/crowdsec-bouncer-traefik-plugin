# Issues

- [ ] note small  `pkg/ratelimit/client.go`
  Why: `Take` logs the raw Redis error at ERROR, so a server that does not know AUTH repeats `rateLimitRedisPassword` in the log. The captcha removes the password from its own line; the rate limit is outside this change.
