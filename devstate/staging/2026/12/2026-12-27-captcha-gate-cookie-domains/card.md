## Motivation
Not yet.

## Implementation
Not yet.

## What this changes
**Operators.** None.

**Admin users.** None.

**Developers.** None.

**End users.** None.

## Merge readiness
In progress. 0 items remain.

Priority: unknown — motivation not written
Reviewed head: c22efd0f
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 1/6 | Not ready |
| CI proof | 1/6 | not seen |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-27-captcha-gate-cookie-domains pushed | `git` |
| OpenSpec | share-captcha-across-subdomains | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/306 | pr-host |
| CI | not seen | caller omitted CI snapshot |
| Local tests | none | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [core_plugin_middleware_captcha-gate](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/openspec/changes/share-captcha-across-subdomains/proposal.md) — modified
- [core_plugin_middleware_config-validation](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/openspec/changes/share-captcha-across-subdomains/proposal.md) — modified
- [core_plugin_middleware_instance-slots](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-27-captcha-gate-cookie-domains/openspec/changes/share-captcha-across-subdomains/proposal.md) — modified


## Deviations from the ask
None.

## Follow-up issues
None.

## How this fits together
Ticket 2026-12-27-captcha-gate-cookie-domains on branch 2026-12-27-captcha-gate-cookie-domains targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/306; CI not seen.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| How many gate cookies does one request get checked, and can the limit hide a valid one? | additive incidental — new bound in the one reader; the caller asks for a bound without a number | assumed — 10. The plugin sets `Path=/` only, so a browser holds at most one host-only cookie plus one per parent domain: 4 for a host of 4 labels, and only if the list changed within one grace period. Edge sends older cookies first, so the newest is last but well inside 10. Ten foreign cookies of this name (another subdomain can plant them) still hide it: the result is a new challenge, never a pass. One such cookie is enough for that today. Cost: 0.8 us per HMAC compiled, 1.8 us under Yaegi v0.16.3. | explore |
| Are list entries normalised or rejected? | additive asked — new setting; caller spec item 4 | assumed — trim, lower-case, drop duplicates, sort. Reject everything else malformed, including a leading or trailing dot, `_`, non-ASCII names (write punycode) and a comma inside an entry. Siblings trim and lower-case (`canonicalFilterWords`, `CanonicalStreamScopes`), but they drop blanks; the caller asks to reject them here. A leading dot would work in net/http; it is rejected so that one spelling exists. A trailing dot passes net/http and no browser would match it. | explore |
| Who owns the request host, and what about a host written with a trailing dot? | additive incidental — reads an existing output; no criterion names the trailing dot | assumed — reuse `req.Hostname()`. When the `Host` header has a trailing dot, set a host-only cookie: Edge drops `Domain=example.com` on `app.example.com.`, which would loop the visitor, and keeps a host-only cookie. | explore |
| What happens when hosts of one domain differ in scheme or in captcha settings? | additive incidental — documentation only; found in this phase | assumed — document two limits. A `Secure` domain cookie set over HTTPS makes the browser ignore the cookie that a plain HTTP host under that domain sets later, so that host keeps challenging: serve all of them over HTTPS. Hosts that list the same domain with different `captchaGateSecret` values overwrite each other's cookie, so the visitor solves again on each change of host. `Secure` handling itself is out of scope. The HTTP case comes from RFC 6265bis and was not run. | explore |
| Is an end-to-end check over two hosts feasible, and what does it prove? | additive asked — new test steps; caller spec item 7 | assumed — yes, in `tests/e2e/mock/scenarios/captcha`, with a curl cookie jar and `--resolve` for two hosts. The router matches on path, so any host reaches it. It proves that the plugin under Yaegi emits a `Domain` that a cookie engine returns to a sibling host and not to `apiexample.com`, and that the sibling accepts it. A local curl probe showed that scoping. It does not prove browser behaviour (order, preflight, SameSite). The Pester suite has no cookie jar per host, so it stays unchanged. The real captcha harness runs in CI on Linux; it was not run in this phase. | explore |


## Findings
None.

## Axis review
None.

## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | 0 added / 3 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | c22efd0feb3eec812212170a7c173fcb11a986e9 | Card must match the branch you measured |

### Stored data model
None.
