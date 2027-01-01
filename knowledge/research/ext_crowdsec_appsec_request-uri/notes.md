# AppSec request URI parsing (CrowdSec v1.8.3)

How CrowdSec AppSec parses `X-Crowdsec-Appsec-Uri` and what it does with a URI that carries a scheme. Source pins: `github.com/crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7` (tag `v1.8.3`) and `github.com/crowdsecurity/crowdsec@3d369d64eb3e9ba770ed39aedc83ffd3170aef4c` (tag `v1.8.2`). Fetched 2026-12-20.

## The URI must be origin-form

`v1.8.3` parses `X-Crowdsec-Appsec-Uri` with `url.ParseRequestURI`. A parse error, or a parsed URL whose `Scheme` is not empty, records a protocol error of kind `malformed_uri` (detail `unexpected scheme "<scheme>"` for the second case). `//host/path` is a path, and `#` is not a fragment delimiter. Owner: `github.com/crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7:pkg/appsec/request.go` (`NewParsedRequestFromRequest`, lines 606-623). Extract: `.sources/request.go-v1.8.3.md`.

`v1.8.2` used `url.Parse` and accepted an absolute URL. Owner: `github.com/crowdsecurity/crowdsec@3d369d64eb3e9ba770ed39aedc83ffd3170aef4c:pkg/appsec/request.go` (line 442). Extract: `.sources/request.go-v1.8.2.md`.

## A protocol error drops the request

The inband runner order is: `pre_eval` hooks, then return if a challenge is required, then return if `pre_eval` set an outcome (for example `GrantChallengeCookie`), then drop on a protocol error that no `pre_eval` hook allowed with `AllowProtocolError`, then body-size check and WAF evaluation. The drop logs `protocol error malformed_uri (...), dropping request` and calls `DropRequest` with reason `protocol error: malformed_uri`, so the bouncer receives a ban. Owner: `github.com/crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7:pkg/acquisition/modules/appsec/appsec_runner.go` (`processRequest` lines 170-191, `dropProtocolError` lines 278-284). Extract: `.sources/appsec_runner.go-v1.8.3.md`.

A `pre_eval` outcome resolves before the protocol-error check, so a request that a grant hook answers is not dropped even with an absolute URI.

## Challenge cookie Secure in v1.8.3

`__crowdsec_challenge` (solved and granted) gets `Secure` and `Partitioned` when the challenge runtime is configured for `SameSite=None`, whatever the URI scheme. Otherwise it gets `Secure` only when the parsed URI scheme is `https`. With an origin-form URI the scheme is empty, so CrowdSec does not set `Secure` in the default `SameSite=Lax` mode. Owner: `github.com/crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7:pkg/appsec/challenge/challenge.go` (`newChallengeCookie`, lines 948-959). Extract: `.sources/challenge.go-v1.8.3.md`.

So a bouncer that sends origin-form and wants the cookie `Secure` on an https client connection must add the attribute itself, and it can receive cookies that already carry `Secure` (SameSite None mode).

## Not measured here

- Whether the official protocol page documents the origin-form requirement (`knowledge/research/ext_crowdsec_appsec_bot-detection/.sources/protocol.md` records its worked example `/login`, which is origin-form).
