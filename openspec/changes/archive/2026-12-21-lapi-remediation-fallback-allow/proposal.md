# Proposal

## Why

Upstream PR #447 (https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/447) made the remediation for unknown LAPI decision types configurable (`remediationFallback`), and on the way it treats a LAPI decision of type `allow` as never stored and never deleted, whatever the fallback. `allow` is not a CrowdSec decision type: it is an AppSec verdict, and upstream reached it only because the AppSec and LAPI names share constants. Fork PR #205 (https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/205) lands `lapiRemediationFallback` on today's master, and the owner decided (2026-12-20) that `allow` gets no special handling: it is an unknown type and follows `lapiRemediationFallback` like `throttle`. Allow as a temporary whitelist was considered and rejected (one decision per slot, and a Deleted row clears the whole slot, so the underlying ban would be lost).

The live spec `core_plugin_lapi_remediation-fallback` already says no type name is special-cased, but no scenario pins `allow` under `captcha` or `ignore`, or an `allow` Deleted row.

## What Changes

- `core_plugin_lapi_remediation-fallback` "Only types other than ban and captcha follow the fallback" gains scenarios for type `allow` under `captcha` (stored as captcha), `ignore` (not stored; its Deleted row keeps a ban on the same Ip), and `ban` (stored as ban). The requirement text is unchanged.
- Tests in `pkg/lapi` pin the same behaviour.
- No code change: `pkg/lapi/client_decisions.go` already has no type-name branch.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_lapi_remediation-fallback`: "Only types other than ban and captcha follow the fallback" — `allow` scenarios.

## Impact

- `pkg/lapi/zzz_unknown_decision_type_test.go` (new `allow` cases).
- No change to configuration, identity, docs or other specs. `core_plugin_lapi_reclaim-key` already lists the fallback next to master's `lapiHttpTimeout`, `lapiStreamTimeout` and `lapiUnhealthyBackOffPeriodSecs` (merge of `origin/master` into this branch).
