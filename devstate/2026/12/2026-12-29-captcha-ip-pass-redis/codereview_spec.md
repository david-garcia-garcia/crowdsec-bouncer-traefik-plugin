# Spec

1. [wrong] Live specs still require the cookie on every solve — `openspec/specs/core_plugin_middleware_captcha-gate/spec.md:29` — "On successful provider verify, the captcha handler SHALL set cookie `crowdsec_captcha_gate`" has no mode and is not MODIFIED by the change, while the delta says that in mode `ip` a solve MUST NOT set it (`pkg/captcha/captcha.go:190`). The same conflict is at `core_plugin_middleware_captcha-siteverify/spec.md:33` and `core_plugin_middleware_captcha-widget/spec.md:34`; `core_plugin_middleware_config-validation/spec.md:172` keeps the gate secret required; and the delta scenario "Stale cache grace ignored" (`openspec/changes/choose-captcha-gate-mode/specs/core_plugin_middleware_captcha-gate/spec.md:25`) says `Check` is false without a cookie, which is untrue for a stored IP
   Fix: Add MODIFIED requirements that limit these sentences and scenarios to mode `cookie` (or say "remembers the solve as `captchaGateMode` says"), and add the mode to the stale-cache scenario
   Status: done
   Argument: MODIFIED requirements added for the four specs, and the mode in the stale-cache scenario.
2. [wrong] The rate limit reads the captcha Redis in more cases than the SHALL allows — `openspec/changes/choose-captcha-gate-mode/specs/core_plugin_middleware_captcha-gate/spec.md:78` — "only when a `captcha` bucket is over its limit", and no command under the limit. A challenge-form POST goes to the captcha gate before any bucket is charged (`pkg/bouncer/bouncer_serve_ratelimit.go`, `isRateLimitChallengeFormAnswer`), and `rateLimitFailureAction` or `rateLimitBackOffAction` `captcha` reaches the same gate (`captchaRateLimitAction`). Both call `Check`, which reads Redis in mode `ip`
   Fix: Reword the requirement and its "Under the limit" scenario to "only when the rate limit is about to answer with the captcha: a `captcha` bucket over its limit, a challenge-form POST, or a failure or backoff action `captcha`"; align the Rate limit section of `design.md`. The code needs no change
   Status: done
   Argument: requirement, scenario and design.md reworded.
3. [wrong] User docs outside the diff are false in mode `ip` — `docs/decisions.md:105` — it says solved captchas "are remembered with a signed cookie on the visitor's browser". Also false in mode `ip`: `docs/differences.md:50` ("belongs to the browser, not to the IP"), `docs/failure-modes.md:199` and `:201` ("their pass is a signed cookie"), `docs/recaptcha-enterprise.md:68` (`captchaGateSecret` required) and `:79` (302 with the cookie), and `docs/rate-limit.md:228` ("redirected back with the captcha cookie")
   Fix: Say "by default" or name `captchaGateMode: cookie` in each sentence, with a link to `captcha.md#cookie-or-ip`; do the same for the packet line `knowledge/devdocs/core_plugin_decisionstore.md:55`
   Status: done
   Argument: every named sentence corrected.
4. [judgement] The outage reference omits the captcha Redis log lines — `docs/failure-modes.md:228` — the table under "How you notice an outage" and the alert advice at `:241` list the lines of the other backends, but not `crowdsec captcha redis unavailable` or `crowdsec captcha redis backoff started` / `ended` (`pkg/captcha/ip_pass.go:31`). The first is only in `docs/captcha.md:60`; the backoff lines are in no user doc
   Fix: Add a captcha Redis row to that table and the lines to the alert advice
   Status: done
   Argument: row and alert advice added.
