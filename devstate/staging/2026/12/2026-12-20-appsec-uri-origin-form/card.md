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
Ready for review. 1 items remain.

Priority: unknown — motivation not written
Reviewed head: 6cb6438e
Owner decision: Required. See Explore Decisions.

## Review scores
| Measure | Result | What it means |
| --- | --- | --- |
| Overall readiness | 6/6 | Ready |
| CI proof | 6/6 | succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50690990046 |
| Local tests proof | N/A | remote PR — CI proof covers this |
| Review resolution | 6/6 | no open PR comments |

## Verification
| Check | Result | Evidence |
| --- | --- | --- |
| Branch | 2026-12-20-appsec-uri-origin-form pushed | `git` |
| OpenSpec | send-appsec-uri-in-origin-form | `openspec/` |
| Pull request | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/249 | pr-host |
| CI | build 50690990046 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50690990046 | https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50690990046 |
| Local tests | passed | handoff.yaml localTests |
| PR comments | no comments | devstate/comments.md |

## Specs
Worktree:
- [build_e2e_pester_crowdsec-stack](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/openspec/changes/send-appsec-uri-in-origin-form/proposal.md) — modified
- [core_plugin_appsec_bot-detection](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/openspec/changes/send-appsec-uri-in-origin-form/proposal.md) — modified
- [core_plugin_appsec_client](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/openspec/changes/send-appsec-uri-in-origin-form/proposal.md) — modified
- [core_plugin_clientrequest_inbound-request](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/openspec/changes/send-appsec-uri-in-origin-form/proposal.md) — modified

Completed:
- [core_plugin_clientrequest_inbound-request](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/openspec/specs/core_plugin_clientrequest_inbound-request/spec.md) — modified


## Deviations from the ask
None.

## Follow-up issues
- [ ] [Reconcile the image pins in the Pester stack spec with the tree](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/blob/2026-12-20-appsec-uri-origin-form/knowledge/debt/2026-12-20-pester-stack-spec-image-pins.md) — the Pester stack spec says image tags match the examples and pins a stale Traefik tag; neither holds in the tree.


## How this fits together
Ticket 2026-12-20-appsec-uri-origin-form on branch 2026-12-20-appsec-uri-origin-form targeting master; PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/249; CI build 50690990046 succeeded https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/actions/runs/50690990046.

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
| Specs in this PR | 0 added / 5 modified | Same list as ## Specs |
| Open reviewer comments walked | 0 FIX / 0 ANSWER / 0 open | Unanswered review is merge risk |
| Reviewed head | 6cb6438e95fa619b66ac38c334f9d95fb4e1ccc6 | Card must match the branch you measured |

### Stored data model
None.
