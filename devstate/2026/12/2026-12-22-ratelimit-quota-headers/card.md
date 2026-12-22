## Motivation
A route with a Redis rate limit counts each request against one or more buckets, for example 100 requests per minute per client address. A client that calls such a route, typically an API client, needs to know how much of that limit is left to pace itself.

The only limit information the client receives is `Retry-After`, and only once a `ratelimit` bucket has denied it. With a limit of 3 requests per minute, the first three responses say nothing about the limit; the fourth is a 429 with the number of seconds to wait. An allowed response never says that one request is left, and the denied one does not say what the limit is.

Operators have no setting to send this information. Traefik documents one for its own Distributed RateLimit middleware: `responseHeaders`, off by default, which adds `X-RateLimit-*` headers to responses. The counters behind this plugin's rate limit already return the limit, the requests left, the period and the reset time, but the plugin discards them.

Left alone, clients can only find the limit by exceeding it, or from documentation the operator has to write and keep current.

Priority: P2 — clients of a rate-limited route only learn their limit by being denied, with `Retry-After` as the workaround

## Implementation
A new boolean, `rateLimitQuotaHeaders`, default `false`, joins the policy of the middleware that has `rateLimitEnabled`. When it is on, every response to a request that a `ratelimit` or `captcha` bucket counted carries `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Period` and `X-RateLimit-Reset`, the four names on the Traefik Hub page of that middleware.

- **Values.** Both counters, sliding window and token bucket, pass on the values their library already returns, so there is no extra Redis command. Period and Reset are whole seconds, rounded up. For a token bucket, Limit is `burst` and Period is the time an empty bucket takes to fill. Traefik's pages do not state a unit for Period or Reset; seconds is this plugin's choice.
- **Several buckets.** All four values come from one bucket: the one that answers, otherwise the one with the fewest requests left, the first in the list on a tie. `log` buckets never supply them.
- **Where they are written.** The rate-limit step sets the headers once, after counting and before any answer. The backend's response, the rate-limit answer, the captcha page of a `captcha` bucket, and a later AppSec, ModSecurity or `captcha` rule answer all carry them.
- **When there are none.** The setting is off, no `ratelimit` or `captcha` bucket counted the request, or a counter returned an error.

`Retry-After` and `rateLimitResponseHeaders` do not change. A separate setting is used because `rateLimitResponseHeaders` defaults to `true`, and reusing it would have switched the new headers on for every existing install. The IETF `RateLimit` and `RateLimit-Policy` fields are not sent.

## What this changes
**Operators.** Set `rateLimitQuotaHeaders: true` on the middleware with `rateLimitEnabled` to send the headers; if the backend already sends the same names, leave it off or stop the backend's, because the client receives both lines.
**Admin users.** None.
**Developers.** In `pkg/ratelimit`, `BucketSet.Charge` takes a new last argument, `withQuota`, `Verdict` gains `Quota`, `Policy` gains `QuotaHeaders`, and every `Counter` must now fill `Limit`, `Remaining`, `Period` and `Reset` in `Status`.
**End users.** Where the operator turns the setting on, clients can read their limit, the requests left, the period and the reset time on every counted response; they should still time retries by `Retry-After`.

## Merge readiness
Ready for review. 0 items remain.

Priority: P2 — clients of a rate-limited route only learn their limit by being denied, with `Retry-After` as the workaround
Reviewed head: fedc6ba1
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51016336779 |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-22-ratelimit-quota-headers pushed | `git` |
| OpenSpec | rate-limit-quota-headers | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/269 | pr-host |
| CI | build 51016336779 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51016336779 | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51016336779 |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [build_e2e_pester_crowdsec-stack](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-ratelimit-quota-headers/openspec/changes/archive/2026-12-22-rate-limit-quota-headers/proposal.md) — modified
- [core_plugin_ratelimit_buckets](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-ratelimit-quota-headers/openspec/changes/archive/2026-12-22-rate-limit-quota-headers/proposal.md) — modified
- [core_plugin_ratelimit_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-ratelimit-quota-headers/openspec/changes/archive/2026-12-22-rate-limit-quota-headers/proposal.md) — modified

Completed:
- [build_e2e_pester_crowdsec-stack](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-ratelimit-quota-headers/openspec/specs/build_e2e_pester_crowdsec-stack/spec.md) — modified
- [core_plugin_ratelimit_buckets](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-ratelimit-quota-headers/openspec/specs/core_plugin_ratelimit_buckets/spec.md) — modified
- [core_plugin_ratelimit_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-ratelimit-quota-headers/openspec/specs/core_plugin_ratelimit_client/spec.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-22-ratelimit-quota-headers on branch 2026-12-22-ratelimit-quota-headers targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/269; CI build 51016336779 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/51016336779.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| Which header names: Traefik's `X-RateLimit-*`, or the `RateLimit-*` the owner wrote? | additive asked — new response headers, no existing caller; Desired "send rate-limit quota headers ... following the model of Traefik's distributed rate limit" | assumed — `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Period`, `X-RateLimit-Reset`, the names on the Traefik Hub page of the middleware the owner named as the model. Go sends them as `X-Ratelimit-Limit` and so on over HTTP/1.1; names ignore case. The IETF `RateLimit` and `RateLimit-Policy` fields are a draft with another syntax and stay out. | explore |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-ratelimit-quota-headers/devstate/staging/2026/12/2026-12-22-ratelimit-quota-headers/codereview_standards.md) — 0 total, 0 pending, 0 completed
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-ratelimit-quota-headers/devstate/staging/2026/12/2026-12-22-ratelimit-quota-headers/codereview_nitpicks.md) — 2 total, 0 pending, 2 completed
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-ratelimit-quota-headers/devstate/staging/2026/12/2026-12-22-ratelimit-quota-headers/codereview_spec.md) — 0 total, 0 pending, 0 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-ratelimit-quota-headers/devstate/staging/2026/12/2026-12-22-ratelimit-quota-headers/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-ratelimit-quota-headers/devstate/staging/2026/12/2026-12-22-ratelimit-quota-headers/codereview_security.md) — 0 total, 0 pending, 0 completed
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-ratelimit-quota-headers/devstate/staging/2026/12/2026-12-22-ratelimit-quota-headers/codereview_performance.md) — 0 total, 0 pending, 0 completed
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-ratelimit-quota-headers/devstate/staging/2026/12/2026-12-22-ratelimit-quota-headers/codereview_dead.md) — 0 total, 0 pending, 0 completed
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-22-ratelimit-quota-headers/devstate/staging/2026/12/2026-12-22-ratelimit-quota-headers/codereview_coverage.md) — 0 total, 0 pending, 0 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 6 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | fedc6ba11f94e4655150ce73a44df9d6821387fa | Card must match the branch you measured |

### Stored data model
None.
