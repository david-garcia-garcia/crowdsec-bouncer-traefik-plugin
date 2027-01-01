# Standards

1. [hard] core_plugin_middleware_captcha-routing — `knowledge/devdocs/core_plugin_middleware_captcha-routing.md:51` — the live rule says past-captcha is only the HMAC gate cookie and "do not reintroduce an IP-keyed grace cache"; `pkg/captcha/ip_pass.go` now does that on purpose, so the packet tells the next reader to remove it
   Fix: State that `Check(req)` reads the gate cookie or, in mode `ip`, the IP pass; keep the ban on the LAPI decision cache only. Correct the same claim in `knowledge/devdocs/core_plugin_decisionstore.md:55` and the captcha-gate entry of `knowledge/devdocs/index_core_plugin.md`
   Status: done
   Argument: corrected as the Fix says.
2. [hard] Leave a trail — `knowledge/devdocs/core_plugin_ratelimit.md:69` — this packet is edited by the diff, but its sample (line 69) and its `serveRateLimit` bullet (line 47) still compute `gateCleared` with `Check(req)`; the code calls `CheckCookie(req)`, and copying the sample adds a Redis call per request in mode `ip`
   Fix: Write `CheckCookie(req)` in both places
   Status: done
   Argument: corrected as the Fix says.
3. [hard] Leave a trail — `docs/differences.md:50` — says a solved captcha belongs to the browser, not to the IP, which is false with `captchaGateMode: ip`; `docs/decisions.md:105` and `docs/failure-modes.md:201` also state the signed cookie as the only way
   Fix: Name the default in the three sentences and link to `captcha.md#cookie-or-ip`; in `docs/failure-modes.md:201` say that neither mode calls the provider for a stored solve
   Status: done
   Argument: corrected as the Fix says.
4. [hard] Leave a trail — `pkg/bouncer/bouncer_serve_ratelimit.go:120` — the comment says the solved redirect comes "with the gate cookie", and `pkg/bouncer/bouncer_serve_captcha.go:95` says "A valid gate cookie plus the challenge marker"; in mode `ip` those paths run without a cookie
   Fix: Say "the solved redirect" and "A solved client that posts the challenge marker"
   Status: done
   Argument: corrected as the Fix says.
5. [hard] Symmetry and consistency — `pkg/captcha/ip_pass.go:138` — an `Admit` error is dropped without a log, although the visitor is challenged because of it; `pkg/appsec/query.go:236`, `pkg/modsecurity/inspect.go:89` and `pkg/lapi/client_decisions.go:157` log it at ERROR
   Fix: Split the condition: return false silently for a client that left and for a ticket not admitted, and log any other `Admit` error at ERROR
   Status: done
   Argument: corrected as the Fix says.
