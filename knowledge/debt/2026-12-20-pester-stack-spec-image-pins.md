# Reconcile the image pins in the Pester stack spec with the tree

IssueKey: 2026-12-20-appsec-uri-origin-form
Size: large
Action: note

## Why this follow-up
`openspec/specs/build_e2e_pester_crowdsec-stack/spec.md` says the Traefik and CrowdSec tags of the Pester stack match this tree's examples and names `traefik:v3.7.11`. The e2e stack runs `traefik:v3.7.19`, and the examples run CrowdSec `v1.7.8` (most) and `v1.8.2` (`examples/modsecurity`), so the "match the examples" clause is false.

## Why it was not taken
This change only moves the e2e CrowdSec tag to `v1.8.3` (it updates that tag in the spec). Example image tags are out of scope of the ticket, and rewriting the clause is a contract decision for the owner: pin the e2e stack alone, or bump every example with it.

## Risks
The spec keeps a requirement nobody checks; a later reviewer may bump examples or e2e to match a stale pin.

## Context
Spec lines: `openspec/specs/build_e2e_pester_crowdsec-stack/spec.md:55`. E2e images: `tests/e2e/real/config/docker-compose.test.yml:5,646`. Examples: `examples/*/docker-compose.yml`.
