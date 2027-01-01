# Spec

1. [wrong] Two requirements contradict — `openspec/changes/observe-only-mode/specs/core_plugin_middleware_observe-only/spec.md:152` — "No request under the prefix SHALL reach next", while a request with an unreadable client address goes to next before the AppSec step, whatever its path
   Fix: Limit the sentence to the requests that the AppSec step handles, and point at the other requirement
   Status: done
   Argument: Sentence narrowed in afcf6cf8; no behavior changed.
2. [judgement] Docs omit an answer that stays — `docs/configuration.md` — the list of answers that stay in every mode under bouncerObserveOnly leaves out the HTTP 302 of a leftover captcha form, which the how-to names
   Fix: Add the 302 to the list
   Status: done
   Argument: Added in afcf6cf8.
3. [wrong] An observed rate limit writes to the client — `pkg/bouncer/bouncer_serve_ratelimit.go` — after the merge of master, a router that observes sends the `X-RateLimit-*` headers of `rateLimitQuotaHeaders`, while the change says that an observed leg writes nothing to the client
   Fix: Ask for no quota while the leg observes, with a test, the docs and the spec deltas
   Status: done
   Argument: Found and fixed in the merge commit; `TestRateLimit_noQuotaHeadersWhileObserving` covers both settings.
