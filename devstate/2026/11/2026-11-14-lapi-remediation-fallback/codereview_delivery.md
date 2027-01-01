# Delivery

## Motivation
CrowdSec LAPI decisions carry a free-text `type`. The plugin remediates two of them, `ban` and `captcha`. Fork PR #198 (https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/198), following upstream issue #402 point 1 (https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/402) and upstream PR #403 point 1 (https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/403), made every other type (for example `throttle` or `challenge`) ingest as a ban, on stream New (Ip, header-mapped scopes, Range) and in the live/none pick. That fails closed, but the operator has no choice. The CrowdSec bouncer spec defines a `remediation_fallback` (ignore / ban / captcha) for exactly this case, and upstream PR #447 (https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/447) now makes it configurable in the original plugin (`remediationFallback`).

A second gap sits on the delete path. Stream Deleted rows never read the type, so a Deleted row of a type the plugin does not remediate still drops whatever the Ip slot or Range CIDR holds. Example: tick 1 stores a ban for `203.0.113.7` and for `10.0.0.0/8`; tick 2 sends only Deleted rows of type `throttle` for the same Ip and CIDR; both bans are gone.

Upstream #447 also stops on one type name: a LAPI decision of type `allow` is never stored and its deletion deletes nothing, whatever the fallback. `allow` is not a CrowdSec decision type; it is an AppSec verdict, reached there because AppSec and LAPI share constants. Upstream PR #433 (https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/433) goes further and treats `whitelist` decisions as an allow that lifts bans. WHITELIST or ALLOW are not valid CrowdSec decisions, and using decisions to allow traffic is an inadequate way to manage whitelists, because the LAPI stream is designed to say WHAT TO BLOCK, not WHAT TO ALLOW. Allowing traffic is done upstream by parser whitelists and LAPI allowlists (`cscli allowlists`), which stop or expire decisions at the source. An allow as a temporary whitelist does not fit this plugin either: the store keeps one decision per slot and a Deleted row clears the whole slot, so the ban under it would be lost when the allow expires.

This is fork PR #205 (https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/205), brought onto today's master. Left alone, operators who run custom types must accept every one as a ban, an unknown-type delete can lift a real ban, and the pressure to special-case `allow` or `whitelist` stays open.

Priority: P2 — operators get no choice for unknown decision types and an unknown-type delete can clear a real ban; the default still fails closed, so the blast radius is limited

## Implementation
One public setting, `lapiRemediationFallback` (`ban` | `captcha` | `ignore`, default `ban`, empty treated as `ban`), validated as an enum in `ValidateParams`. It lives on the LAPI connection: `lapi.New` reads it from the middleware that opens the connection and holds the effective value on `lapi.Client`; a subscriber's value is unused, as for `lapiStreamScopes`.

The policy stays at LAPI ingest. `ingestRemediationKind` keeps `ban` / `captcha` unchanged and maps every other type to the fallback letter (`t`, `c`) or to empty under `ignore`, TRACE-logging `handleStreamCache:unknownType` with `type` and `fallback`. Every ingest site reads empty as "not stored": `streamPutItem` (Ip and header scopes), the Range New branch, and the live/none strongest pick, so an IP whose only decisions are unknown-type passes under `ignore`. One `Client` predicate, `deletedTypeClearsStore`, guards both Deleted shapes (Ip/header and Range): under `ignore` an unknown-type Deleted row deletes nothing, so it never clears another decision on the slot; under `ban` / `captcha` it keeps the whole-slot delete (the existing multi-decision-per-key debt).

How this differs from upstream #447: no type name is special-cased, so `allow` follows `lapiRemediationFallback` like `throttle` (tests pin it under all three values, and an upstream-style `allow` short-circuit makes them fail); the `ignore` delete rule also covers header scopes and Range; unknown types log at TRACE, not INFO; a `captcha` decision on a router without captcha keeps the ordinary captcha path (ban page) instead of going through the fallback, and AppSec unknown actions are not routed through it.

The effective value is part of the shared LAPI identity: the Client Open key, next to master's parsed `lapiHttpTimeout` / `lapiStreamTimeout` and `lapiUnhealthyBackOffPeriodSecs`, and, only when it is not `ban`, the `SessionHex` store identity (`omitempty`). A change of value opens a new Client and a new DecisionStore that refills from LAPI; default deployments keep their `SessionHex` and Redis keys. User docs (`docs/concepts.md` Decisions, `docs/configuration.md` LAPI section and full example), usage devdocs, live specs and the debt note carry the whitelist / allow position.

Not breaking: the default `ban` is the behaviour of fork PR #198.

## What this changes
**Operators.** New optional key `lapiRemediationFallback` (`ban` default, `captcha`, or `ignore`) on the middleware that connects to LAPI decides what happens to decision types other than `ban` and `captcha`, `allow` included; changing it from `ban` forks the decision store, which refills from LAPI, and it is separate from `bouncerLapiFailureAction`.
**Admin users.** None.
**Developers.** No LAPI decision type name may be special-cased (`allow` and `whitelist` included); unknown types go only through `lapiRemediationFallback`, which is part of the LAPI Open key and, when not `ban`, of `SessionHex`.
**End users.** None.
