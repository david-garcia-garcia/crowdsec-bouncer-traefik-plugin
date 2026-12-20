# Devdocs impact
change: send-appsec-uri-in-origin-form

pin: origin/master...4e230b7a (30 reviewable paths)

## Units
- Inbound request (origin-form request URI snapshot) — subsystem — `pkg/clientrequest/request.go`, spec `core_plugin_clientrequest_inbound-request`
- AppSec query and challenge relay (URI header, Secure on relayed cookies) — subsystem — `pkg/appsec/query.go`, `pkg/bouncer/bouncer_serve_appsec_verdict.go`, specs `core_plugin_appsec_client`, `core_plugin_appsec_bot-detection`
- Real-stack e2e (CrowdSec image tag) — pattern — `tests/e2e/real/config/docker-compose.test.yml`, spec `build_e2e_pester_crowdsec-stack`

## Findings
- [x] stale-usage  Inbound request — `core_plugin_clientrequest_inbound-request`: Gotcha described history ("Dest OR of TLS with proto `https` is gone"); Key files lacked the relay that now reads `req.Scheme()`; root-domain index row did not name the origin-form URI
  Produced: Gotcha now states the present rule (a set proto wins over TLS); added `pkg/bouncer/bouncer_serve_appsec_verdict.go` to Key files; `index_core_plugin.md` row names host name and origin-form request URI. Language (`OriginFormURI`) and How to use were already updated by implement.
- [x] stale-usage  AppSec query and challenge relay — `core_plugin_appsec`: Gotcha on relayed `user_cookies` omitted the `Secure` append under https
  Produced: Gotcha names the `; Secure` append and `relayedAppsecCookie`. How-to (URI header, relay rule, scheme owner) was already updated by implement.

No `missing-packet`, `language-gap`, or `wrong-fold`: both subsystems have their packet, `OriginFormURI` is a Language term, and the cookie rule is usage, not a new term. `build_e2e_real` already names `v1.8.3`.

## Usage docs (README, docs/)
none. No text describes the absolute AppSec URI, `X-Crowdsec-Appsec-Uri`, or CrowdSec setting `Secure` from the URI scheme. `docs/concepts.md` (bot detection) needs no change: operators configure nothing new.

## Research note flagged by prepare
`knowledge/research/ext_crowdsec_appsec_bot-detection/notes.md` is pinned to the CrowdSec `v1.8.0` engine; its `Secure`-from-URI-scheme facts are correct for that pin, and implement added the pointer to `ext_crowdsec_appsec_request-uri/notes.md` for `v1.8.3`. No plugin-behaviour claim in it is stale. No change.

## Conductor items
- `openspec/changes/send-appsec-uri-in-origin-form/design.md` decision 1: only a nil `URL` stores `/` (`New` needs a non-nil request). Fixed.
- Pester stack spec image pins (`traefik` tag, "match the examples"): out of scope, left to a later ticket; `knowledge/debt/2026-12-20-pester-stack-spec-image-pins.md` stays.

## Outside this change (not edited)
- `knowledge/devdocs/core_plugin_middleware_local-plugin.md:75` uses history wording ("no longer holds"); unrelated unit.
