# Explore

## Concepts

Upstream origin: [maxlerebourg/crowdsec-bouncer-traefik-plugin#456](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/456), commit `e9af3207` (skips every client header whose `http.CanonicalHeaderKey` starts with `X-Crowdsec-Appsec-` inside the AppSec copy loop; no trace forwarding upstream).

### Units this change touches

- `newAppsecForwardRequest` — `pkg/appsec/query.go` — builds the outbound AppSec request: `wafhop.CopyEndToEndHeaders` (Add), then Sets Api-Key, Ip, Verb, Host, Uri, User-Agent, and Http-Version only when `ProtoMajor > 0`. The filter and the Transaction-Id Set go here.
- `appsec.Policy` — `pkg/appsec/query.go` — per-call input the bouncer builds on every `Query` (today only `FailureAction`). The per-request trace value rides here.
- `Client.Query` — `pkg/appsec/query.go` — the only caller of `newAppsecForwardRequest` (line 122).
- `CopyEndToEndHeaders` — `pkg/wafhop/header.go` — shared copier (hop-by-hop + exact `omit` names). Stays unchanged.
- `applyAppsecServeHTTP` — `pkg/bouncer/bouncer_serve_appsec.go` — the only production `Query` caller; builds `appsec.Policy` per request with this router's settings.
- `handleBanStatusServeHTTP` — `pkg/bouncer/bouncer_serve_remediation.go` — resolves `{{ .TraceID }}` inline as `trustedTraceID(req.Header.Get(b.traceCustomHeader))` when the setting is non-empty.
- `trustedTraceID` — `pkg/bouncer/trustedtraceid.go` — sanitizer `^[A-Za-z0-9_.:-]{1,200}$`, unexported, one caller.
- `identityFrom` — `pkg/appsec/session.go` — the AppSec leg identity (listener knobs only; no trace field).
- Docs: `README.md`, `docs/configuration.md` (`bouncerTraceHeadersCustomName`), `docs/how-to/request-id-on-ban-page.md`.

### How they connect

```
client request (req.Header, never mutated by the AppSec copy)
   │
   ├─ Bouncer (per router, AppSec leg subscriber)
   │     traceID(req) = trustedTraceID(req.Header.Get(traceCustomHeader))  ← one helper
   │        ├──► ban page {{ .TraceID }}            (handleBanStatusServeHTTP)
   │        └──► appsec.Policy{FailureAction, <trace field>}  (applyAppsecServeHTTP)
   │
   └─ appsec.Client (shared leg; identity = listener knobs only)
         Query(req, pol, ctrl) → newAppsecForwardRequest
            1. CopyEndToEndHeaders(dst, req.Header, "Content-Length")
            2. drop every dst key with prefix X-Crowdsec-Appsec- (any casing)
            3. Set Api-Key, Ip, Verb, Host, Uri, User-Agent, [Http-Version]
            4. Set X-Crowdsec-Appsec-Transaction-Id = pol trace value, when non-empty
         ──► CrowdSec AppSec: request_uuid = Coraza tx id = UNIQUE_ID = that header, else a random UUID
```

### Call sites (roots searched: every `*.go` in the worktree)

- `newAppsecForwardRequest`: 1 caller (`pkg/appsec/query.go:122`); no test calls it directly.
- `Query` in production: 1 (`pkg/bouncer/bouncer_serve_appsec.go:66`).
- `appsec.Policy` literals: 69 lines in 11 files (1 production in `pkg/bouncer/bouncer_serve_appsec.go`, the rest tests in `pkg/appsec` and `pkg/bouncer`). All are `Policy{}` or keyed `FailureAction:`, so a new field is additive.
- `CopyEndToEndHeaders`: 3 callers (`pkg/appsec/query.go:232`, `pkg/modsecurity/inspect.go:72` and `:110`) plus `pkg/wafhop/zzz_header_test.go`.
- `trustedTraceID`: 1 caller (`pkg/bouncer/bouncer_serve_remediation.go:54`).
- `traceCustomHeader`: set in `pkg/bouncer/bouncer.go:126`, read only in `bouncer_serve_remediation.go:52-53`.

### Reproduce

Reproduced, both sides.

- Plugin side, a throwaway local probe test through `Query` with the existing `forwardCaptureRoundTripper` (deleted after the run): a client `X-Crowdsec-Appsec-Transaction-Id: client-chosen` plus a lower-case key `x-crowdsec-appsec-transaction-id: noncanonical` reached AppSec as `X-Crowdsec-Appsec-Transaction-Id=["client-chosen" "noncanonical"]` (`Header.Add` folds the lower-case key into the canonical one). With `ProtoMajor = 0`, a client `X-Crowdsec-Appsec-Http-Version: 09` reached AppSec unchanged. A client `X-Crowdsec-Appsec-Ip` was replaced by the plugin's value (the Set wins).
- CrowdSec side, a throwaway local probe on the e2e `crowdsec` service alone (`crowdsecurity/crowdsec:v1.8.3`, `LEVEL_DEBUG=true`, listener 7422, then `down -v`): a request with `X-Crowdsec-Appsec-Transaction-Id: e2e-probe-trace-42` logged `request_uuid=e2e-probe-trace-42` and `tx_id=e2e-probe-trace-42`; same for a CRS-blocked request (403); a 300-character value was kept whole; `odd value <x> "q"` was kept as is.

### Outside facts

- `knowledge/research/ext_crowdsec_appsec_transaction-id/` (new this run): CrowdSec v1.8.3 and v1.8.2 `pkg/appsec/request.go` take the header unchecked (no pattern, no length limit) as `ParsedRequest.UUID`, which is the Coraza transaction id, Coraza `UNIQUE_ID`, the `request_uuid` log field and `evt.Parsed.req_uuid`. CrowdSec reads and strips exactly eight `X-Crowdsec-Appsec-*` names (`forwardedHeaders`); any other name in the namespace reaches Coraza as a client header. CRS 4 sampling (rules 901400-901450) hashes `UNIQUE_ID` when `tx.sampling_percentage` is below 100.
- In-tree: `knowledge/research/ext_crowdsec_appsec_request-uri/` (same v1.8.3 pin), devdocs `core_plugin_appsec.md`, `core_plugin_wafhop_shared-request.md`.

## Decisions

- Filter seam: in `newAppsecForwardRequest`, right after `CopyEndToEndHeaders` and before the plugin's Sets, delete every outbound key that starts with `X-Crowdsec-Appsec-`, compared case-insensitively (a prefix constant next to the other AppSec header constants). It covers Transaction-Id, the `ProtoMajor = 0` Http-Version case, and any future control header.
- Trace transport: a new per-request field on `appsec.Policy` (for example `TransactionID`); `newAppsecForwardRequest` receives it from `Query` and Sets `X-Crowdsec-Appsec-Transaction-Id` only when non-empty, after the filter. Widen the `Policy` doc comment from "per-route fallback" to the per-request inputs the bouncer chooses.
- Trace value owner: the Bouncer. One helper (for example `traceID(req)`) returns `trustedTraceID(req.Header.Get(b.traceCustomHeader))`, or `""` when the setting is empty; both the ban page and `applyAppsecServeHTTP` call it, so the ban page and AppSec `request_uuid` match by construction. `trustedTraceID` stays unexported in `pkg/bouncer`; `pkg/appsec` does not re-read or re-validate the header.
- Leg identity: unchanged. `identityFrom` holds listener knobs only and `Policy` is built per request by the subscribing router, so changing `bouncerTraceHeadersCustomName` never opens a new AppSec Client (owner Open + SetAlias and subscriber Watch stay as they are).
- Trace header name inside the namespace (for example `X-Crowdsec-Appsec-Transaction-Id` itself): works. The bouncer reads the value from the inbound `req.Header`, which the AppSec copy never mutates; the filter acts on the outbound copy only; the plugin then Sets the sanitized value.
- Real e2e: feasible and measured. A Pester test can grep `docker logs crowdsec-test` (existing `Get-LogSince` / `Get-ContainerLogLines` in `tests/e2e/real/TestUtils.ps1`) for `request_uuid=<value>`, because the compose file runs CrowdSec with `LEVEL_DEBUG: "true"`. Shape: an AppSec router with `bouncerTraceHeadersCustomName`, a unique valid trace value → line present; a unique client `X-Crowdsec-Appsec-Transaction-Id` → absent, checked in the same window as the positive control; an invalid trace value → absent.
- Unit tests (`pkg/appsec`): canonical and lower-case client Transaction-Id dropped; client Http-Version dropped when `ProtoMajor = 0`; a non-protocol client header still forwarded; a Policy trace value Set once (and it replaces a client value). `pkg/bouncer`: valid value forwarded, invalid and empty dropped, setting empty → no Transaction-Id, ban page and AppSec get the same value.
- Rejected: a prefix or predicate option in `pkg/wafhop` — ModSec has no control headers, `CopyEndToEndHeaders` has 3 callers for 1 user of the option, and the wafhop gotcha keeps pattern filters out of the shared copy so a client cannot hide headers from a WAF. The rule is AppSec protocol and belongs with the AppSec header constants.
- Rejected: putting the trace value on `clientrequest.Request` — its doc keeps per-router state off that type (`Scopes, remediation origin, and captcha state stay off this type`), and the trace header is a per-router setting.
- Rejected: a new `Query` parameter — changes a signature with 69 `appsec.Policy` call lines around it, where a field is additive.
- Rejected: making the trace header an AppSec connection setting — out of scope on `requirement.md` and it would split the shared leg per router.
- Live contract: `openspec/specs/core_plugin_appsec_client` (requirements "Forward path strips hop-by-hop headers" and "Query forwards client HTTP version", whose line "Other `X-Crowdsec-Appsec-*` headers SHALL remain unchanged" needs restating). No spec or devdoc covers the ban-page `{{ .TraceID }}` today (searched `openspec/specs`, `knowledge/devdocs`). Devdocs to update later: `core_plugin_appsec.md` (forward-copy bullet), possibly `core_plugin_middleware_ban-page.md`.

## Open questions

- Q: Should the docs warning also mention CRS sampling?
  Rank: additive asked — one sentence in docs this change writes; requirement "Owner decision 3" names the trusted-proxy warning
  Decision: resolved — owner (2026-12-21) accepted the docs row as written: yes, one sentence: when CRS sampling is below 100 %, whoever picks the transaction id also picks whether CRS inspects the request (CRS rule 901410 hashes `UNIQUE_ID`). This is one more reason the header must come from a trusted proxy or CDN.
  By: pullrequest
- Q: Drop the whole `X-Crowdsec-Appsec-` namespace from the client copy, or only the eight names CrowdSec reads?
  Rank: additive asked — adds a filter step in the outbound copy and one step at the top of `ServeHTTP`; requirement "Owner decision 1" names dropping every client header in the namespace, and the owner's 2026-12-21 answer on this row extends it to the request forwarded to the backend
  Decision: resolved — owner (2026-12-21): drop every client header in the namespace, compared case-insensitively, from BOTH the request sent to AppSec and the request forwarded to the backend. No client can spoof a CrowdSec control header, and nothing reaches the backend that AppSec did not see. The backend no longer receives client headers in that namespace on a router that runs AppSec; README and `docs/configuration.md` say so (present tense), and the card's Operators line carries the behaviour change.
  By: propose
- Q: Where does the prefix filter live: `newAppsecForwardRequest` or a new option in `pkg/wafhop`?
  Rank: additive asked — one exported helper in `pkg/appsec` with 2 call sites (`newAppsecForwardRequest`, `Bouncer.ServeHTTP`) plus one predicate in `pkg/configuration`; requirement Unknowns names this placement and "Owner decision 1" names the filter
  Decision: assumed — one predicate `configuration.IsAppsecHeaderName` with the prefix constant `configuration.AppsecHeaderPrefix` and the startup check, in their own file `pkg/configuration/appsec_header_namespace.go` (same package as `ValidateParams`, like `origin_based_decision_remap.go`; `pkg/configuration` is the leaf both `pkg/appsec` and `pkg/bouncer` import), and one helper `appsec.DropClientAppsecHeaders(http.Header)` in `pkg/appsec/query.go` (collect, then delete). `newAppsecForwardRequest` calls it on the outbound copy after `CopyEndToEndHeaders` and before the plugin's Sets (the Client's protocol guarantee, for any caller of `Query`); the Bouncer calls it on the inbound request (the backend guarantee). `pkg/wafhop` unchanged (see Decisions, rejected alternatives).
  By: implement
- Q: Who owns the trace id fact the AppSec request carries?
  Rank: additive asked — one Bouncer helper replaces an inline expression with 1 caller; requirement "Owner decision 2" names reusing `trustedTraceID` and matching the ban page
  Decision: assumed — the Bouncer owns it (per-router `bouncerTraceHeadersCustomName` plus `trustedTraceID`). One helper feeds both the ban page and the AppSec Policy, so `pkg/appsec` never reads that header itself.
  By: explore
- Q: How does the per-router trace value reach the shared AppSec Client without becoming part of its identity?
  Rank: additive asked — new field on `appsec.Policy`, all 69 literal lines are empty or keyed; requirement Tensions names a per-request value that must not open a new connection
  Decision: assumed — a per-request `Policy` field; `identityFrom` is untouched, so a setting change never opens a new AppSec Client.
  By: explore
- Q: Does CrowdSec validate or length-limit `X-Crowdsec-Appsec-Transaction-Id`?
  Rank: additive asked — no code shape changes; requirement Unknowns asks to re-verify the CrowdSec claim
  Decision: resolved — no. v1.8.3 `pkg/appsec/request.go:591-594` (same in v1.8.2 at 427-429) uses any non-empty value as is; a 300-character value and `odd value <x> "q"` were kept in a measured run. `trustedTraceID` (token, at most 200 characters) is the only bound, applied by the bouncer.
  By: explore
- Q: Does CrowdSec read any other client-steerable `X-Crowdsec-Appsec-*` header the plugin does not Set?
  Rank: additive asked — no code shape changes; requirement Unknowns names this check
  Decision: resolved — CrowdSec reads exactly eight: the six the plugin always Sets, `-Http-Version` (Set only when `ProtoMajor > 0`, so a client value leaks when it is 0; measured) and `-Transaction-Id`. Dropping the namespace loses nothing CrowdSec reads.
  By: explore
- Q: What happens when `bouncerTraceHeadersCustomName` itself is a name in the `X-Crowdsec-Appsec-` namespace?
  Rank: additive incidental — one new startup check in `ValidateParams`; no criterion names it, it follows from the owner's 2026-12-21 answer (row 1) that strips the inbound request
  Decision: resolved — conductor (follows owner decision: drop the namespace everywhere). Rejected at startup. The Bouncer strips the namespace from the inbound request before it reads the trace header, so such a name would never carry a value. `ValidateParams` fails with an error that names `BouncerTraceHeadersCustomName` and the namespace when this router runs AppSec (`bouncerEnabled` and either `appsecEnabled` or `appsecInstanceName`); `plugin.New` returns it before any Open. A router without AppSec accepts the name (nothing is stripped there).
  By: implement
- Q: Can a real e2e prove the trace value reaches CrowdSec as `request_uuid`?
  Rank: additive asked — new Pester context and a new dynamic-file router; requirement Unknowns asks for it
  Decision: resolved — yes, by grepping `docker logs crowdsec-test` for `request_uuid=<value>` (debug lines, present because the compose file sets `LEVEL_DEBUG: "true"`; measured on v1.8.3). Propose adds a dedicated router (`/trace-id-appsec`, file `tests/e2e/real/config/dynamic/appsec-trace-id.yml`, whoami backend, `bouncerTraceHeadersCustomName: X-Request-Id`) instead of changing `bouncer-appsec`, so the other AppSec cases keep their configuration; the whoami body also proves the backend receives no client `X-Crowdsec-Appsec-*` header.
  By: propose
- Q: How do the docs phrase "access logs"?
  Rank: additive asked — docs wording only; requirement Unknowns notes the plugin writes no access logs
  Decision: assumed — say the id shows in Traefik access logs when the operator adds that header to `accessLog.fields.headers`, as `docs/how-to/verdict-in-access-logs.md` already says for the remediation header.
  By: explore
- Q: Which value is used when the trace header has several values?
  Rank: additive asked — behaviour of the helper this change creates
  Decision: assumed — the first (`Header.Get`), which is what the ban page uses today, so both stay equal.
  By: explore
- Q: On which routers, and where in `ServeHTTP`, does the Bouncer strip the namespace from the inbound request?
  Rank: additive asked — one new step at the top of `ServeHTTP`; the owner's 2026-12-21 answer (row 1) names the backend request
  Decision: resolved — conductor (follows owner decision: drop the namespace everywhere); the strip also applies to trusted clients on routers with AppSec. On every router that runs AppSec (`appsecLeg.subscribed`), right after the `bouncerEnabled` check and before client IP resolution, the trusted-client bypass, the action-rule fold, and every leg. So the result never depends on runtime state (trusted client, bypass rule, gate back-off, failure action, AppSec client not yet published) and the backend never sees a header AppSec could not have seen. Routers without AppSec, and a router with `bouncerEnabled: false`, keep the headers untouched: they have no AppSec protocol to protect, and stripping there would change ModSec-only or LAPI-only routers for no gain. ModSec on an AppSec router sees the stripped request, like the backend.
  By: implement
- Q: Which other per-router settings may name a request header in the namespace on a router that runs AppSec?
  Rank: additive incidental — the same startup check covers three more existing settings; no criterion names them, they follow from stripping before IP resolution, the rule fold, and the scope lookup
  Decision: resolved — conductor (follows owner decision: drop the namespace everywhere): keep the broader startup rejection. None. Besides `bouncerTraceHeadersCustomName`, `ValidateParams` rejects `bouncerForwardedHeadersCustomName`, a `bouncerDecisionScopeHeaders` header, and a `bouncerActionRules` `headers` key in the namespace on such a router, each error naming its key. Each would otherwise silently never see its header (client IP from the wrong source, a scope or rule that never matches).
  By: implement
