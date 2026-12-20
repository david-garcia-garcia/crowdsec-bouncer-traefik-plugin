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
In progress. 1 items remain.

Priority: unknown — motivation not written
Reviewed head: 02ded359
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
| Branch | 2026-12-20-appsec-uri-origin-form pushed | `git` |
| OpenSpec | none | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/249 | pr-host |
| CI | not seen | caller omitted CI snapshot |
| Local tests | none | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
None.

## Deviations from the ask
None.

## Follow-up issues
- [ ] [Reconcile the image pins in the Pester stack spec with the tree](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/knowledge/debt/2026-12-20-pester-stack-spec-image-pins.md) — the Pester stack spec says image tags match the examples and pins a stale Traefik tag; neither holds in the tree.


## How this fits together
Ticket 2026-12-20-appsec-uri-origin-form on branch 2026-12-20-appsec-uri-origin-form targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/249; CI not seen.

## Explore Decisions
| Question | Rank | Decision | By |
| --- | --- | --- | --- |
| What name and shape does the origin-form getter on `clientrequest.Request` take? | additive asked — adds one method and one snapshot field to an existing type, existing callers keep working; Owner decision 1 ("Add a method on `clientrequest.Request` for it") | assumed — `OriginFormURI() string`, stored by `New` as `(&url.URL{Path: URL.Path, RawPath: URL.RawPath, RawQuery: URL.RawQuery}).RequestURI()` (empty path gives `/`, a valid `RawPath` is kept, `//x/y` stays a path). Nil `URL` gives `/`. Not `RequestURI()`, which would shadow the embedded `*http.Request` field that `EstimatedSize` reads. Same value for HTTP/1.1 origin-form, absolute-form (`URL.Host` set), and HTTP/2 (`:path`). | explore |


## Findings
None.

## Axis review
None.

## Agent review details

### Review metrics
| Metric | Value | Why it matters |
| --- | --- | --- |
| Specs in this PR | none | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 02ded359d3d6751dd9f20a4a5a0da69a89244aa4 | Card must match the branch you measured |

### Stored data model
None.
