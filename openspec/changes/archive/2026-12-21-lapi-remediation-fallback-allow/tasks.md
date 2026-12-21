# Tasks

## 1. Pin allow as an ordinary unknown type

- [x] 1.1 Add a stream test in `pkg/lapi/zzz_unknown_decision_type_test.go`: a stream New Ip row of type `allow` stores `t` under `ban` (and empty), `c` under `captcha`, nothing under `ignore`; verify with `go test ./pkg/lapi/ -run Allow`
- [x] 1.2 Add a stream test: under `ignore`, an Ip ban then a later Deleted row of type `allow` for that Ip keeps `t`; under `ban`, the same Deleted row clears the slot; verify with `go test ./pkg/lapi/ -run Allow`. Extra mutation: `deletedTypeClearsStore` always true makes `TestStreamDeletedAllowTypeFollowsFallback`, `TestStreamDeletedUnknownTypeFollowsFallback` and `TestStreamCountsSkipIgnoredRows` fail; reverted
- [x] 1.3 Add a live-pick test: an `allow`-only live list picks the `allow` row under `ban` and `captcha` and nothing under `ignore`; verify with `go test ./pkg/lapi/ -run Allow`
- [x] 1.4 Mutation check: a temporary `allow` short-circuit in `ingestRemediationKind` (return empty before the fallback, as upstream #447 does) makes 1.1 to 1.3 fail; revert and record the result in `devstate`. Result: `TestStreamNewAllowTypeFollowsFallback`, `TestStreamDeletedAllowTypeFollowsFallback`, `TestStrongestLiveDecisionAllowTypeFollowsFallback` and `TestStreamPutItemUnknownTypeStoresBan` fail; reverted

## 2. Shared LAPI identity

- [x] 2.1 Add a test in `pkg/lapi/zzz_remediation_fallback_identity_test.go`: with non-default `lapiHttpTimeout` and `lapiStreamTimeout`, changing only `lapiRemediationFallback` changes the ownership (Open) key, and `ban` equals omitted; verify with `go test ./pkg/lapi/ -run RemediationFallback`
- [x] 2.2 Mutation check: dropping `RemediationFallback` from `ownershipFrom` makes 2.1 fail; revert and record the result. Result: `TestOwnershipKey_RemediationFallbackJoinsTimeouts` and `TestSessionHex_RemediationFallbackChangeForksStoreAndClient` fail; reverted
