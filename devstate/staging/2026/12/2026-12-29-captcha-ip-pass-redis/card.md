## Motivation
A visitor who solves a captcha gets a signed cookie, and that cookie is the only record of the solve. It counts for one browser and one host name.

A client that does not keep the cookie is challenged again, although its address already solved a captcha. Three cases show it: a client without cookie storage is challenged on every request; a second browser or application on the same address starts from zero; and a visitor who solved the captcha on `www.example.com` is asked again on `shop.example.com`.

No setting remembers a solve by address. A site with clients that cannot keep cookies has to accept the repeated challenges or stop asking those clients for a captcha.

Priority: P2 — real end-user pain for clients that keep no cookie, with a limited blast radius

## Implementation
A new setting on the middleware that sets up the captcha chooses one of two places for a solve: the signed cookie, or Redis under the client IP. The two are never combined.

With the IP choice, a right answer writes one Redis entry, scoped by captcha provider and site key, that expires with the grace period. When a captcha is due, the plugin looks that entry up instead of reading the cookie. Every Traefik replica on the same Redis sees it.

Each Redis call has at most 250 ms. If Redis does not answer, the visitor gets the captcha. After 5 failures in a row, Redis is skipped for 10 seconds.

The rate limit normally checks the cookie before it counts a request. With the IP choice it counts first, and asks Redis only when it is about to answer with a captcha, so ordinary requests cost no extra Redis call. As a result, captcha buckets keep counting an address that already solved the captcha, and let it through.

## What this changes
**Operators.** `captchaGateMode: ip` with `captchaRedisHost` (and optionally `captchaRedisPassword`, `captchaRedisPasswordFile`, `captchaRedisDatabase`) remembers solves by IP. The default, `cookie`, behaves as before. In mode `ip`, `captchaGateSecret` is not required, everyone behind one address shares a solve, and ERROR `crowdsec captcha redis unavailable` reports an outage.
**Admin users.** None.
**Developers.** `captcha.Client.Check` can call Redis, so call it only when a captcha is due; `CheckCookie` is the check that never leaves the process.
**End users.** On a site that chooses mode `ip`, one solved captcha counts for every client on that address, without a cookie, until the grace period ends.

## Merge readiness
Ready for review. 1 items remain.

Priority: P2 — real end-user pain for clients that keep no cookie, with a limited blast radius
Reviewed head: 8bdf755f
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/52470897082 |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-29-captcha-ip-pass-redis pushed | `git` |
| OpenSpec | choose-captcha-gate-mode | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/340 | pr-host |
| CI | build 52470897082 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/52470897082 | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/52470897082 |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_middleware_captcha-gate](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/openspec/changes/archive/2026-12-29-choose-captcha-gate-mode/proposal.md) — modified
- [core_plugin_middleware_captcha-siteverify](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/openspec/changes/archive/2026-12-29-choose-captcha-gate-mode/proposal.md) — modified
- [core_plugin_middleware_captcha-widget](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/openspec/changes/archive/2026-12-29-choose-captcha-gate-mode/proposal.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/openspec/changes/archive/2026-12-29-choose-captcha-gate-mode/proposal.md) — modified

Completed:
- [core_plugin_middleware_captcha-gate](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/openspec/specs/core_plugin_middleware_captcha-gate/spec.md) — modified
- [core_plugin_middleware_captcha-siteverify](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/openspec/specs/core_plugin_middleware_captcha-siteverify/spec.md) — modified
- [core_plugin_middleware_captcha-widget](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/openspec/specs/core_plugin_middleware_captcha-widget/spec.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/openspec/specs/core_plugin_middleware_config-validation/spec.md) — modified


## Deviations from the ask
- taken: a request from the same IP passes the captcha without a cookie. → it passes, and `captcha` buckets keep counting it. — `pkg/bouncer/bouncer_serve_ratelimit.go` — a lookup before counting would add one Redis call to every request of a policy with a `captcha` bucket.. Requester: not asked.


## Follow-up issues
- [ ] [pkg/ratelimit/client.go](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/pkg/ratelimit/client.go) — `Take` logs the raw Redis error at ERROR, so a server that does not know AUTH repeats `rateLimitRedisPassword` in the log. The captcha removes the password from its own line; the rate limit is outside this change.


## How this fits together
Ticket 2026-12-29-captcha-ip-pass-redis on branch 2026-12-29-captcha-ip-pass-redis targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/340; CI build 52470897082 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/52470897082.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| What does a visitor get in mode `ip` when Redis cannot answer? | additive asked — new mode this change creates; Desired line 1 | assumed — the captcha, also right after solving it, until Redis answers. Never a ban and never a free pass; there is no failure-action setting. After 5 failures in a row Redis is skipped for 10 seconds, so challenged requests do not each wait for the timeout. | explore |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/devstate/staging/2026/12/2026-12-29-captcha-ip-pass-redis/codereview_standards.md) — 5 total, 0 pending, 5 completed
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/devstate/staging/2026/12/2026-12-29-captcha-ip-pass-redis/codereview_nitpicks.md) — 4 total, 0 pending, 4 completed
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/devstate/staging/2026/12/2026-12-29-captcha-ip-pass-redis/codereview_spec.md) — 4 total, 0 pending, 4 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/devstate/staging/2026/12/2026-12-29-captcha-ip-pass-redis/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/devstate/staging/2026/12/2026-12-29-captcha-ip-pass-redis/codereview_security.md) — 1 total, 0 pending, 1 completed
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/devstate/staging/2026/12/2026-12-29-captcha-ip-pass-redis/codereview_performance.md) — 1 total, 0 pending, 1 completed
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/devstate/staging/2026/12/2026-12-29-captcha-ip-pass-redis/codereview_dead.md) — 0 total, 0 pending, 0 completed
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-29-captcha-ip-pass-redis/devstate/staging/2026/12/2026-12-29-captcha-ip-pass-redis/codereview_coverage.md) — 4 total, 0 pending, 4 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 8 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 8bdf755fc0a56b5bddc65f6bfc275e6f53675aec | Card must match the branch you measured |

### Stored data model
- **New store**, Redis (`captchaRedisHost`, only with `captchaGateMode: ip`): key `captcha:pass:<captchaProvider>:<hash of the site key>:<client IP>`. Its value is the Unix time of the solve; it expires after `captchaGracePeriodSeconds`. One entry per address that solved the captcha, written on each solve. No migration is needed: the entries are created on write, and the previous version does not read them.
