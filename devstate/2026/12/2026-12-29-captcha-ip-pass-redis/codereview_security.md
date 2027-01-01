# Security

1. [judgement] Secrets in logs — `pkg/captcha/ip_pass.go:149` — the raw reply text of Redis is logged at ERROR; a server that does not know `AUTH` echoes its arguments, so `captchaRedisPassword` reaches the log. Judgement, not hard: it needs a password set for a server without `AUTH` (renamed or a proxy). Confirmed with a stand-in that sends that reply; `replyError` in the vendored client maps only `NOAUTH`, `WRONGPASS`, `NOPERM`, `ERR AUTH ` and `ERR Client sent AUTH`. `pkg/ratelimit/client.go` `Take` logs its error the same way
   Quote:
   ```
   "msg":"crowdsec captcha redis unavailable", ... "error":"ERR unknown command 'AUTH', with args beginning with: 'TOPSECRET' "
   ```
   Fix: Log the error only when it is a simpleredis or context sentinel, else a fixed text such as `redis error reply`
   Status: done
   Argument: the password is replaced with *** in the logged error; a test covers it. pkg/ratelimit is outside the diff, see issues.md.
