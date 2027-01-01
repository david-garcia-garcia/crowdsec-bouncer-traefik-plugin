# Standards

1. [hard] Leave a trail — `zzz_servehttp_body_read_bound_test.go:27` — the round-2 bound test adds `countingBody.Read`, `countingBody.Close`, the type `bodyReadBoundCase`, `boundTestMax` and `boundTestMin` with no comment that says their job
   Fix: Add one succinct job comment to each of those types and functions
   Status: done
   Argument: Added a job comment to `Read`, `Close`, `bodyReadBoundCase`, `boundTestMax` and `boundTestMin`; `go vet .` clean, `TestServeHTTP_BodyReadBound` green.
2. [hard] Leave a trail — `knowledge/research/std_go_net-http_body-read-deadline/.sources/local-go1256-body-deadline-probe.md:2` — the source note's `url:` and output-file fields point at a local temporary scratch path (with the local user folder) that is not in the tree, and the sibling note `local-go1256-body-deadline-probe-2026-11-23.md:2` names a local session id; a reader cannot follow either reference and the committed text carries machine-local detail
   Fix: Describe both sources as a local throw-away probe that is not in the tree, without the machine path or session id
   Status: done
   Argument: Both `url:` lines now read "local throw-away probe (not in tree)", and the output-file path is replaced by "not kept"; the measured tables are unchanged.
3. [judgement] Duplicated Code — `pkg/bouncer/zzz_body_read_timeout_test.go:26` — the same `stallingTestBody` is copied into `pkg/appsec/zzz_test_helpers_test.go:79`, `pkg/bouncer/zzz_body_read_timeout_test.go:26` and `pkg/modsecurity/zzz_inspect_test.go:441`, with a variant `stalledTestBody` at `pkg/wafhop/zzz_body_read_deadline_test.go:18`; `newUnknownLengthTestRequest` is redefined in `pkg/appsec`, `pkg/modsecurity` and `pkg/wafhop` with three signatures
   Fix: Put one stalled-body and unknown-length-request helper in a test-support package (the `pkg/yaegitest` pattern), or accept the per-package copies as test-local
   Status: skipped
   Argument: Judgement: small test-local doubles in four packages; a shared test-support package is a cross-package refactor beyond this change.
4. [judgement] core_plugin_wafhop_shared-request (Gotcha line 37) — `pkg/wafhop/body.go:81` — `limit >= 1` is enforced by the doc comment only: a negative limit would reach `data[:limit]` and panic under `TruncateAtLimit`; both production callers pass at least 1 (`configuration.EffectiveAppsecBodyLimit`, `modsecBodyLimit` validated `>= 1`), and the packet line 37 now states the caller rule
   Fix: Optionally fail fast in `ReadBody` on `limit < 1` with a classified error instead of a slice panic
   Status: skipped
   Argument: Judgement: no production caller can pass a non-positive limit, and the contract is on the `ReadBody` comment and in the devdocs packet.
