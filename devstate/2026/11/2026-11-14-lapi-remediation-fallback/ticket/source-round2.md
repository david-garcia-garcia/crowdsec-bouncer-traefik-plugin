# Rebase and land PR #205: configurable remediation for unknown LAPI decision types

## Upstream origin
- Upstream PR: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/447 (commit 292ab34d, "make the remediation for unknown decision types configurable"). Its commit message says the CrowdSec remediation component specification calls this `remediation_fallback`.
- Fork PR being landed: https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/205 (branch `2026-11-14-lapi-remediation-fallback`, base 3388bbca from 2026-11-14).
- The delivery card MUST cite upstream #447 and fork #205.

## Facts (verified 2026-12-20)
Today `pkg/lapi/client_decisions.go` `ingestRemediationKind` maps every type other than ban/captcha to ban (fork #198), not configurable. Branch #205 adds `lapiRemediationFallback: ban | captcha | ignore` (default ban), with `ignore` not storing the decision and not letting its stream deletion clear another decision on the same slot, plus live-mode ranking, identity/reclaim, specs and tests.

## Owner decision (2026-12-20)
1. Bring #205 onto current master (rebase or re-apply), resolve conflicts, keep it coherent with today's code/docs/specs.
2. NO special handling of `allow`: it is not a standard CrowdSec decision type (it is an AppSec action; upstream applied it to LAPI types only as a side effect of sharing constants). An `allow` decision is just another unknown type and follows `lapiRemediationFallback`.
3. Considered and rejected: `allow` as a temporary whitelist (the store keeps one decision per IP slot and a stream deletion clears the whole slot, so a naive version would lose the underlying ban when the allow expires). Do not implement it.
