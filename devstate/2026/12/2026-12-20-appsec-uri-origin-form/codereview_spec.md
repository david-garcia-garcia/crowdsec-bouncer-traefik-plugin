# Spec

1. [judgement] Stale image clause restated — `openspec/changes/send-appsec-uri-in-origin-form/specs/build_e2e_pester_crowdsec-stack/spec.md:4` — the MODIFIED "CI runs Pester and mock as separate jobs" keeps "tags SHALL match this tree's examples (`traefik:v3.7.11`, ...)" while the e2e stack runs `traefik:v3.7.19` and the examples run CrowdSec `v1.7.8` / `v1.8.2`
   Fix: Decide whether the e2e stack pins its own tags or the examples follow it, then restate the clause to match the tree
   Status: skipped
   Argument: judgement; pre-existing clause recorded as a note in `knowledge/debt/2026-12-20-pester-stack-spec-image-pins.md` (issues.md row), owner decides the pinning contract; not applied unattended.
2. [judgement] Nil request in design — `openspec/changes/send-appsec-uri-in-origin-form/design.md:33` — decision 1 says a nil request stores `/`, but `New` dereferences `httpReq.URL` (and already dereferenced `httpReq.Host`), so only a nil `URL` gives `/`
   Fix: Say "a nil `URL` stores `/`" in decision 1
   Status: skipped
   Argument: judgement; design-text wording only, nil `*http.Request` was never supported by `New` and no spec SHALL names it; not applied unattended.
