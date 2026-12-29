# Performance

1. [judgement] Unbounded concurrency — `pkg/captcha/ip_pass.go:80` — the client keeps the default pool of 8 sockets and 200 ms pool wait, and `call` (line 147) records a pool-wait error as a Redis failure. Concurrent captcha-due requests grow the queue; once waits pass 200 ms, 5 failures open the gate and every solved IP is challenged for 10 seconds although Redis is healthy. Unsolved clients drive it, also with challenge-form POSTs that no rate-limit bucket charges. It fails closed, and it needs high concurrency, so it is judgement
   Note:
   ```
   Compiled Go on Windows, in-process Redis stand-in behind a delaying proxy, 5 lookups per goroutine, all for a solved IP:
   nominal 1 ms delay: 500 concurrent, 0 of 2500 refused; 2000 concurrent, 7848 of 10000 refused, gate open
   nominal 5 ms delay: 100 concurrent, 0 of 500 refused; 500 concurrent, 1881 of 2500 refused, gate open
   Not measured under Yaegi or with a real Redis.
   ```
   Fix: Do not record `simpleredis.IsPoolWait` errors as backend failures, and set a larger `PoolSize` and `MaxIdleConns` (the rate limit defaults to 64)
   Status: done
   Argument: a pool wait is not recorded in the gate, and the pool holds 64 connections; a test covers it.
