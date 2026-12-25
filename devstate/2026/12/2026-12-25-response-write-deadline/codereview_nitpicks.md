# Nitpicks

1. [hard] Name for the scope — `pkg/bouncer/bouncer_own_answer.go:13` — the WARN said the client did not read the response; the deadline also ends when the client is still sending its request body
   Fix: Say that the client did not receive the response
   Status: done
   Argument: The text is `client did not receive the response before the write deadline; response cut` in code, spec and docs.
