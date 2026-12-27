## Motivation
A captcha decision, for example one on the visitor's IP, applies to every host behind the plugin. The cookie that remembers the solve, `crowdsec_captcha_gate`, is set without a `Domain`, so the browser returns it only to the host where the captcha was solved. A visitor who solves it on `www.example.com` is asked again on `shop.example.com`, and once more on every other subdomain.

It is worse for calls between subdomains. A page on `app.example.com` that calls `api.example.com` with `fetch` receives the challenge page instead of its data, and a script cannot solve a captcha.

The check also reads only the first cookie of that name. That is enough while each cookie belongs to one host. Once a browser can hold one for the host and one for the domain, it sends both, usually the older one first. An old cookie that is no longer valid, because the IP or the secret changed, would then hide the valid one, and the visitor would be challenged in a loop.

AWS WAF solves the same problem with [token domain lists](https://docs.aws.amazon.com/waf/latest/developerguide/waf-tokens-domains.html). No upstream issue or PR asks for this.

Priority: P2 — visitors solve one captcha per subdomain and calls between subdomains fail; `bypassCaptcha` rules are a partial workaround

## Implementation
- **Setting.** `captchaGateCookieDomains` is an optional list on the middleware with `captchaEnabled: true`. One function in `pkg/configuration` trims, lower-cases, checks, de-duplicates and sorts it; startup validation, the captcha instance key and the captcha client all use its result. An entry that is not a bare domain with a dot stops the middleware with an error that names the setting. The syntax check is the one `http.SetCookie` applies, so an accepted entry is always written.
- **Cookie domain.** After a solve, the cookie gets the shortest listed domain that equals the request host or that the host ends with after a dot. Without a match, or with an empty list, the `Set-Cookie` header is the same as before. The signed value does not change: it never held a host.
- **Check.** The request passes when any of its first 10 gate cookies is valid. The limit bounds the signature work an attacker can cause. This also applies with an empty list.
- **Instance identity.** The normalized list is part of the key of the shared captcha instance. An empty list keeps the present key.
- **Proof.** Unit tests cover each rule. The mock end-to-end scenario solves on `app.example.com` with a curl cookie jar, passes on `api.example.com`, and is still challenged on `apiexample.com`. curl is not a browser: cookie order and preflight behaviour were measured separately on Edge.

**Turning it off.** Emptying the list makes new cookies host-only again. Domain cookies already issued stay valid until they expire.

**Rolling back to an older plugin version.** A valid domain cookie keeps working, because the signed value is the same. The older version reads only the first gate cookie, though. If a visitor's domain cookie has become invalid (their IP or the secret changed), it can hide the new cookie they get from solving again, and they are challenged until the old one expires, after `captchaGracePeriodSeconds` (24 hours by default). The same can happen on replicas that still run the older version during a rollout. Nothing is stored on the server, so there is no data to migrate.

## What this changes
**Operators.** Optional `captchaGateCookieDomains: [example.com]` on the captcha middleware shares a solve across subdomains; every host needs the same `captchaGateSecret` and `captchaGateBindIp`, and the browser sends the cookie to every subdomain, also those not behind the plugin.
**Admin users.** None.
**Developers.** None.
**End users.** With the list set, one solved captcha counts on all the subdomains of a listed domain; with or without it, an old invalid cookie does not hide a valid one.

## Merge readiness
Ready for review. 0 items remain.

Priority: P2 — visitors solve one captcha per subdomain and calls between subdomains fail; `bypassCaptcha` rules are a partial workaround
Reviewed head: e210821c
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/52099365066 |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-27-captcha-gate-cookie-domains pushed | `git` |
| OpenSpec | share-captcha-across-subdomains | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/306 | pr-host |
| CI | build 52099365066 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/52099365066 | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/52099365066 |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_middleware_captcha-gate](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/openspec/changes/archive/2026-12-27-share-captcha-across-subdomains/proposal.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/openspec/changes/archive/2026-12-27-share-captcha-across-subdomains/proposal.md) — modified
- [core_plugin_middleware_instance-slots](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/openspec/changes/archive/2026-12-27-share-captcha-across-subdomains/proposal.md) — modified

Completed:
- [core_plugin_middleware_captcha-gate](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/openspec/specs/core_plugin_middleware_captcha-gate/spec.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/openspec/specs/core_plugin_middleware_config-validation/spec.md) — modified
- [core_plugin_middleware_instance-slots](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/openspec/specs/core_plugin_middleware_instance-slots/spec.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-27-captcha-gate-cookie-domains on branch 2026-12-27-captcha-gate-cookie-domains targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/306; CI build 52099365066 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/52099365066.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| How many gate cookies does one request get checked, and can the limit hide a valid one? | additive incidental — new bound in the one reader; the caller asks for a bound without a number | assumed — 10. The plugin sets `Path=/` only, so a browser holds at most one host-only cookie plus one per parent domain: 4 for a host of 4 labels, and only if the list changed within one grace period. Edge sends older cookies first, so the newest is last but well inside 10. Ten foreign cookies of this name (another subdomain can plant them) still hide it: the result is a new challenge, never a pass. One such cookie is enough for that today. Cost: 0.8 us per HMAC compiled, 1.8 us under Yaegi v0.16.3. | explore |
| Are list entries normalised or rejected? | additive asked — new setting; caller spec item 4 | assumed — trim, lower-case, drop duplicates, sort. Reject everything else malformed, including a leading or trailing dot, `_`, non-ASCII names (write punycode) and a comma inside an entry. Siblings trim and lower-case (`canonicalFilterWords`, `CanonicalStreamScopes`), but they drop blanks; the caller asks to reject them here. A leading dot would work in net/http; it is rejected so that one spelling exists. A trailing dot passes net/http and no browser would match it. | explore |
| Who owns the request host, and what about a host written with a trailing dot? | additive incidental — reads an existing output; no criterion names the trailing dot | assumed — reuse `req.Hostname()`. When the `Host` header has a trailing dot, set a host-only cookie: Edge drops `Domain=example.com` on `app.example.com.`, which would loop the visitor, and keeps a host-only cookie. | explore |
| What happens when hosts of one domain differ in scheme or in captcha settings? | additive incidental — documentation only; found in this phase | assumed — document two limits. A `Secure` domain cookie set over HTTPS makes the browser ignore the cookie that a plain HTTP host under that domain sets later, so that host keeps challenging: serve all of them over HTTPS. Hosts that list the same domain with different `captchaGateSecret` values overwrite each other's cookie, so the visitor solves again on each change of host. `Secure` handling itself is out of scope. The HTTP case comes from RFC 6265bis and was not run. | explore |
| Is an end-to-end check over two hosts feasible, and what does it prove? | additive asked — new test steps; caller spec item 7 | assumed — yes, in `tests/e2e/mock/scenarios/captcha`, with a curl cookie jar and `--resolve` for two hosts. The router matches on path, so any host reaches it. It proves that the plugin under Yaegi emits a `Domain` that a cookie engine returns to a sibling host and not to `apiexample.com`, and that the sibling accepts it. A local curl probe showed that scoping. It does not prove browser behaviour (order, preflight, SameSite). The Pester suite has no cookie jar per host, so it stays unchanged. The scenario passed in a Linux container under Yaegi v1 and v2. | implement |


## Findings
None.

## Axis review
[Standards](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/devstate/2026/12/2026-12-27-captcha-gate-cookie-domains/codereview_standards.md) — 3 total, 0 pending, 2 completed, 1 skipped
[Nitpicks](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/devstate/2026/12/2026-12-27-captcha-gate-cookie-domains/codereview_nitpicks.md) — 0 total, 0 pending, 0 completed
[Spec](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/devstate/2026/12/2026-12-27-captcha-gate-cookie-domains/codereview_spec.md) — 0 total, 0 pending, 0 completed
[Scope](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/devstate/2026/12/2026-12-27-captcha-gate-cookie-domains/codereview_scope.md) — 0 total, 0 pending, 0 completed
[Security](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/devstate/2026/12/2026-12-27-captcha-gate-cookie-domains/codereview_security.md) — 1 total, 0 pending, 1 completed
[Performance](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/devstate/2026/12/2026-12-27-captcha-gate-cookie-domains/codereview_performance.md) — 1 total, 0 pending, 0 completed, 1 skipped
[Dead](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/devstate/2026/12/2026-12-27-captcha-gate-cookie-domains/codereview_dead.md) — 0 total, 0 pending, 0 completed
[Test coverage](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/devstate/2026/12/2026-12-27-captcha-gate-cookie-domains/codereview_coverage.md) — 0 total, 0 pending, 0 completed


## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 6 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | e210821c3b7d5a0b71e9ca6523357cf0b186a2ae | Card must match the branch you measured |

### Stored data model
None.
