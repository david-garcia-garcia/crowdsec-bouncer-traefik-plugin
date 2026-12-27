# Reject an oversized captcha gate cookie before computing its HMAC

IssueKey: 2026-12-27-captcha-gate-cookie-domains
Size: small
Action: note

## Why this follow-up
`validateGateValue` (`pkg/captcha/gate.go`) computes the HMAC over the whole value it receives, without looking at its length first. `maxCheckedGateCookies` bounds how many gate cookies one `Check` validates, but not how large each one is: only the request header limit of Traefik does. A client that is asked for a captcha can make the plugin hash far more than a real cookie holds.

## Why it was not taken
Low severity, owner decision on 2026-12-27. Only a request that gets a captcha reaches this code, the client has to send the bytes that are hashed, and it was already so with a single cookie.

## Risks
A limit below the longest value the plugin issues would challenge a legitimate visitor in a loop.

## Context
A value is `v1.<unix_issued>.<0|1>.<ip>.<signature>`: about 105 bytes with the longest IPv6 text form and a 43-character signature. Proposed: a constant of 256 bytes, checked in `validateGateValue` before the HMAC, so an oversized cookie is invalid and still counts towards `maxCheckedGateCookies`. Add a test that the longest value the plugin issues passes and that a correctly signed oversized one does not, and a scenario in the `core_plugin_middleware_captcha-gate` spec.
