# Requirement
IssueKey: 2026-12-22-ratelimit-quota-headers

The caller spec follows in full, up to `## Current (code)`. `## Ask` holds the only words of the owner. `## Conductor choices` are assumptions, not owner decisions.

# Send the X-RateLimit-* headers of Traefik's distributed rate limit, opt-in

## Ask (owner, in chat, 2026-12-22, translated from Spanish)

"I would like to support what is missing: it does not send RateLimit-* headers. Can you generate a PR with opd-workflow to support those headers, which should be activated via config just as Traefik's official distributed rate limiter does?"

This takes the follow-up in `knowledge/debt/2026-11-20-rate-limit-ratelimit-response-headers.md`. Delete that file when it lands. No upstream PR or issue is known.

## Verified facts

- Traefik Hub's Distributed RateLimit has a boolean `responseHeaders`, default `false`. Its reference page lists `X-RateLimit-Remaining`, `X-RateLimit-Limit`, `X-RateLimit-Period`, `X-RateLimit-Reset` and says the headers "indicate how many tokens are left in the bucket" after the reservation for the request.
  https://doc.traefik.io/traefik-hub/api-gateway/reference/routing/http/middlewares/ref-distributed-rate-limit
- The Traefik Proxy page for the same middleware lists three of them, without `X-RateLimit-Period`.
  https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/distributed-ratelimit/
- Neither page states the unit of Reset or Period, whether allowed responses carry the headers, or how several limits combine. Do not claim more parity than that.
- The IETF fields (`RateLimit`, `RateLimit-Policy`) are still an Internet-Draft (draft-ietf-httpapi-ratelimit-headers-12) and a different scheme.
- The vendored utilities v1.0.12 already return `Limit`, `Remaining`, `Period` and `Reset` in `tokenbucket.Status` and `windowcounter.Status`. `pkg/ratelimit` drops them when it maps to its own `Status`. No extra Redis call and no library change is needed.
- `rateLimitResponseHeaders` (default `true`) exists here and controls `Retry-After` only.

## Conductor choices (not stated by the owner; explore checks them, and they go on the card as assumed)

1. Header names are Traefik's `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Period`, `X-RateLimit-Reset`, because the owner named that middleware as the model. The unprefixed IETF names are out of scope.
2. A new owner-side boolean, proposed name `rateLimitQuotaHeaders`, default `false`. Reusing `rateLimitResponseHeaders` would switch the headers on for every existing install, because it defaults to true. `Retry-After` behaviour does not change.
3. It is part of the owner's policy: subscribers do not read their own value, and it enters the ownership key like the other policy settings.
4. Sent on allowed responses and on rate-limit answers.
5. With several buckets, one set of values: the answering bucket on a deny; otherwise the enforcing bucket (`ratelimit` or `captcha`) that is closest to its limit. `log` buckets never supply the values.
6. No headers when nothing was charged (bypass, no matching bucket, no owner) or when the counter failed.
7. Reset and Period are whole seconds rounded up, Reset relative to now.

## Points explore must settle with evidence

- What happens when the backend sets its own `X-RateLimit-*` headers. Headers set on the writer before `next` may end up duplicated by Traefik's proxy. Decide and document.
- What Reset means for each algorithm (sliding window: end of the current window, not full recovery; token bucket: until full), so the docs say it precisely.
- Buffered sliding window: Remaining is one replica's view.

## Out of scope

IETF fields, queuing, a memory store, LAPI/AppSec/ModSec answers, changes to traefik-middleware-utilities.

## Done when

Setting validated and documented (`docs/configuration.md`, `docs/rate-limit.md`), specs and usage docs updated, unit tests for both algorithms, multi-bucket selection, off by default, deny and allow, and a Yaegi-safe implementation with a real-stack e2e assertion.


## Current (code)

- The library status carries `Limit`, `Remaining`, `Period`, `Reset`: `vendor/github.com/david-garcia-garcia/traefik-middleware-utilities/windowcounter/status.go`, `vendor/github.com/david-garcia-garcia/traefik-middleware-utilities/tokenbucket/status.go` (v1.0.12, `go.mod`).
- `ratelimit.Status` keeps only `Allowed` and `RetryAfter`: `pkg/ratelimit/counter.go`. The two adapters drop the rest: `pkg/ratelimit/sliding_window_counter.go`, `pkg/ratelimit/token_bucket_counter.go`.
- `Verdict` reports only buckets over their limit; an allowed hit leaves no trace in it: `Charge` in `pkg/ratelimit/charge.go`.
- The only quota-related response header is `Retry-After`, written by `answerRateLimit` when `policy.ResponseHeaders` is true: `pkg/bouncer/bouncer_serve_ratelimit.go`.
- An `X-RateLimit-*` or `RateLimit-*` writer: `not found` outside `vendor/`.
- `rateLimitResponseHeaders` exists with default `true`: `pkg/configuration/configuration.go`. It is copied to `ratelimit.Policy.ResponseHeaders` by `rateLimitSettings`: `plugin.go`.
- A `rateLimitQuotaHeaders` setting: `not found`.
- The whole `Policy` is part of the ownership key: `OwnershipKey` in `pkg/ratelimit/client.go`. Subscribers answer with the owner's `Policy()`: `pkg/bouncer/bouncer_serve_ratelimit.go`.
- The rate-limit step runs after LAPI and before AppSec, ModSecurity and `next`: `ServeHTTP` path in `pkg/bouncer/bouncer.go`.
- Counter error, no matching bucket, `bypassRateLimit` and an unpublished owner write no quota header today: `pkg/bouncer/bouncer_serve_ratelimit.go`, `pkg/ratelimit/charge.go`.
- The live spec forbids the headers ("`RateLimit-*` headers SHALL NOT be sent"): `openspec/specs/core_plugin_ratelimit_buckets/spec.md`.
- The live spec lists the policy settings and the ownership key: `openspec/specs/core_plugin_ratelimit_client/spec.md`.
- Operator docs of the setting and of the answer: `docs/configuration.md`, `docs/rate-limit.md`, `docs/how-it-works.md` (list of the shared policy settings). Usage doc: `knowledge/devdocs/core_plugin_ratelimit.md`.
- Real-stack tests of the leg: `tests/e2e/real/rate_limit.Tests.ps1`, `tests/e2e/real/rate_limit_captcha.Tests.ps1`, `tests/e2e/real/rate_limit_shared.Tests.ps1`.
- The follow-up this takes: `knowledge/debt/2026-11-20-rate-limit-ratelimit-response-headers.md`.

## Desired

- From the owner: send rate-limit quota headers, switched on by configuration, following the model of Traefik's distributed rate limit.
- Everything more specific (header names, setting name and default, which responses, bucket selection, rounding) is in `## Conductor choices` and is assumed.

## Affected

- `pkg/ratelimit` (status, charge, policy), `pkg/bouncer` (rate-limit step), `pkg/configuration`, `plugin.go`.
- `openspec/specs/core_plugin_ratelimit_buckets`, `openspec/specs/core_plugin_ratelimit_client`.
- `docs/configuration.md`, `docs/rate-limit.md`, `docs/how-it-works.md`, `knowledge/devdocs/core_plugin_ratelimit.md`, the debt file above.
- Unit tests of those packages and the real-stack Pester tests.

## Unknowns

Explore owns these.

- A backend that sets its own `X-RateLimit-*`: duplicated, replaced or kept. Not measured.
- What Traefik itself does in that case, and the unit it uses for Reset and Period: the caller spec says its pages do not state it. The Traefik pages were not re-read in prepare.
- "Closest to its limit" (choice 5) has no measure: lowest `Remaining`, or lowest share of `Limit`. The tie rule is also open.
- Whether a captcha bucket's challenge page, and the page a cleared challenge form gets, count as "rate-limit answers" (choice 4).
- Whether `Reset` can saturate or exceed a useful number for a very slow token bucket (`tokenbucket.Status` saturates it).
- Cost under Yaegi of the extra values on every allowed request. Not measured.

## Tensions

- Owner words vs choice 1: the owner wrote `RateLimit-*` and also named Traefik's middleware as the model. Traefik's names carry the `X-` prefix. Choice 1 follows the model, not the literal names. This row needs the owner's review first.
- Setting name: Traefik's option is `responseHeaders`, default `false`. Here `rateLimitResponseHeaders` already exists with default `true` and means `Retry-After`. Choice 2 adds a second setting, so the names do not line up with Traefik's.
- Choice 4 vs the out-of-scope line "LAPI/AppSec/ModSec answers": AppSec and ModSecurity run after the rate-limit step on the same response writer, so headers set for an allowed request would also be on a later AppSec or ModSecurity answer unless they are removed (`pkg/bouncer/bouncer.go`).
- Choice 4 vs the existing test wording: `tests/e2e/real/rate_limit_captcha.Tests.ps1` says "a challenge page is not a rate-limit answer" and expects no `Retry-After` on it.
- Token bucket: the library's `Limit` is `burst` and `Period` is `burst` / rate, not the bucket's `requests` and `window`. For the sliding window they are `requests` and `window`. The same header has a different source per algorithm.
- Sliding window: `Reset` is the end of the current window, while `Retry-After` can be later (`docs/rate-limit.md`), so one deny can carry a `Reset` smaller than its `Retry-After`.
- Live spec vs ask: `core_plugin_ratelimit_buckets` says the headers SHALL NOT be sent. The change must modify that requirement.
