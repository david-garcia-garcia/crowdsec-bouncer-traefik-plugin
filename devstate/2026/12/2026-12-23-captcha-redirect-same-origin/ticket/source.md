# Captcha redirects must stay on the visitor's origin

Origin of the ask: owner, chat 2026-12-23, after a review of other forks. The same defect is fixed in
Greite/crowdsec-bouncer-traefik-plugin branch `fix/captcha-form-parsing` (commit 13a9f76e) and in upstream
maxlerebourg/crowdsec-bouncer-traefik-plugin#452 (open). Cite the upstream PR in the card Motivation. This is a separate
implementation, not a cherry-pick. It closes `knowledge/debt/2026-11-14-captcha-redirect-same-origin-path.md`.

## Problem
A solved captcha and a leftover challenge form answer `302` with `Location` set to `req.URL.String()`. For the request
target `//evil.example/` that value is `//evil.example/`, which a browser reads as another host. For an absolute-form
target it carries the scheme and the host of that target.

## Desired
1. Both redirects send the visitor to the path and query of the request on the same origin, never to another host.
2. An ordinary path and its query stay as they are.
3. Tests cover both redirects with `//evil.example/`, an absolute-form target, and an ordinary path with a query.

## Out of scope
The other parts of the upstream pull request (form reader limits, multipart, token in the query).
