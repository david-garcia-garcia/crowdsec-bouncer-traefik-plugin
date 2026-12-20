# Explore

## Concepts

Units this change touches (measured on branch head c38031cd, same code as origin/master 8ea3178b):

- `pkg/clientrequest/request.go`, `clientrequest.Request`: inbound-request snapshot. Owns the scheme token (`schemeOf`, `Scheme()`) and today the absolute URL (`absoluteURL`, `AbsoluteURL()`, stored by `New` at line 50). Gains the origin-form getter.
- `pkg/appsec/query.go:251`, `newAppsecForwardRequest`: builds the request to CrowdSec AppSec. Sets `X-Crowdsec-Appsec-Uri`, today from `req.AbsoluteURL()`.
- `pkg/bouncer/bouncer_serve_appsec_verdict.go:84-85`, `handleAppsecResponseServeHTTP`: relays an AppSec `challenge` (or unknown action with a page) envelope. Copies each `decision.UserCookies` entry to `Set-Cookie` unchanged. Gains the `Secure` rule.
- `pkg/captcha/gate.go:87`: captcha gate cookie, already `Secure` when `req.Scheme() == "https"`. Not changed; it is the existing pattern the relay rule copies.
- `tests/e2e/real/config/docker-compose.test.yml:646`: the one CrowdSec image line of the real e2e stack, shared by all four Pester domains (`PesterDomains.ps1`, CI matrix `lapi, appsec, lifecycle, modsec` in `.github/workflows/e2e.yml`).
- `tests/e2e/real/origin_scheme.Tests.ps1` + `config/appsec-configs/e2e-origin-scheme-grant.yaml`: real-stack proof that both cookies follow the scheme. Comments describe CrowdSec setting `Secure` from the URI scheme.
- `tests/e2e/mock/mocklapi/main.go:219-250`: mock AppSec, matches verdicts with `strings.Contains` on the URI header. Origin-form only removes the host from what it matches.

How they connect:

```
client ──> Traefik ──> bouncer ServeHTTP
                         │ clientrequest.New(httpReq, ip)      scheme token = proto-then-TLS (owner)
                         │
                         ├─ appsec.Query ── X-Crowdsec-Appsec-Uri ──> CrowdSec AppSec
                         │      today: AbsoluteURL()  "http://host/p?q"   v1.8.3: ParseRequestURI
                         │      new:   OriginFormURI() "/p?q"             scheme != "" -> malformed_uri -> drop (ban)
                         │
                         │   <── {action: challenge, user_cookies: ["__crowdsec_challenge=..; Path=/; HttpOnly; SameSite=Lax"]}
                         │        CrowdSec Secure: SameSite=None mode always; else iff URI scheme == https
                         │        (origin-form -> no Secure in Lax mode)
                         │
                         └─ handleAppsecResponseServeHTTP
                                for each user_cookies entry:
                                  new: if req.Scheme()=="https" && no Secure attribute -> append "; Secure"
                                rw.Header().Add("Set-Cookie", entry)
```

Call sites (roots searched: every `*.go`, `*.ps1`, `*.yaml`, `*.yml`, `*.md` in the worktree except `devstate/` and `.git`):

- `AbsoluteURL()`: 1 non-test caller (`pkg/appsec/query.go:251`) + 3 tests (`pkg/clientrequest/zzz_request_test.go:93,105,120`). Other mentions are devdocs (`knowledge/devdocs/core_plugin_appsec.md:52`, `core_plugin_clientrequest_inbound-request.md:6,13,23,29,34,55`), the live spec `openspec/specs/core_plugin_clientrequest_inbound-request/spec.md:51-64`, and archived changes (history, not touched).
- `decision.UserCookies`: 1 reader (`pkg/bouncer/bouncer_serve_appsec_verdict.go:84`). Allow and captcha verdicts never relay cookies (`answerAppsecVerdict`).
- URI header assertion in unit tests: `pkg/appsec/zzz_query_test.go:575` (`Test_appsecQuery_originFormURIUsesConstructorScheme`, expects `https://app.example/foo?q=1`).
- Secure unit proof: `pkg/bouncer/zzz_dual_cookie_secure_test.go:62` (`assertChallengeCookieSecure`); its stub adds `; Secure` itself from the URI scheme (lines 65-69).
- CrowdSec image tag: 1 line in the e2e stack (`docker-compose.test.yml:646`). Comment mentions of 1.8.2 in tests: `tests/e2e/real/appsec.Tests.ps1:41`, `config/appsec-configs/e2e-rate-limit.yaml:1` (the latter says "v1.8.2+", still true).
- Live contracts that name the absolute URI or the relay: `openspec/specs/core_plugin_appsec_client/spec.md:74-80` (Requirement "AppSec URI is the inbound-request absolute URL"), `openspec/specs/core_plugin_clientrequest_inbound-request/spec.md:3,51-64` (Purpose line + Requirement "Absolute client-facing URL uses constructor scheme"), `openspec/specs/core_plugin_appsec_bot-detection/spec.md:32-33,78-80` (Requirement "Challenge is relayed to the client"), `openspec/specs/build_e2e_pester_crowdsec-stack/spec.md:55,92` (CrowdSec tag `v1.8.0`, already stale against the tree's `v1.8.2`).

Reproduce: not reproduced in this phase. The failure was measured by prepare on 2026-12-20 (`requirement.md` § Evidence: 6 of 17 failed with 403 on v1.8.3, 59 `malformed_uri` drops in the CrowdSec log). The mechanism was re-read in vendor source at tag `v1.8.3` (commit `8a7a1774`): `pkg/appsec/request.go:606-623`, `appsec_runner.go:170-191` and `278-284`, `challenge.go:948-959`; and `v1.8.2` (`3d369d64`) `request.go:442` (`url.Parse`). All lines match the conductor's citations.

Outside facts used:

- Research written this phase: `knowledge/research/ext_crowdsec_appsec_request-uri/` (v1.8.3 ParseRequestURI + scheme check, drop order, `newChallengeCookie` Secure rule including the `SameSite=None` mode). Pointer added to `knowledge/research/ext_crowdsec_appsec_bot-detection/notes.md`.
- Existing research: `knowledge/research/ext_crowdsec_appsec_bot-detection/` (envelope fields, `user_cookies` are `http.Cookie.String()` output, official protocol example URI `/login`).
- In-tree Go facts: `net/url.URL.RequestURI()` returns `EscapedPath()` (which keeps a valid `RawPath`), `/` when empty, plus `?RawQuery` when set; `//x/y` stays a path. CrowdSec v1.8.3 parses `//host/path` as a path too (comment at `request.go:608`).
- Cookie attribute parsing: RFC 6265 §5.2 (attribute name is the text before `=`, matched case-insensitively; `Secure` takes no value). Not stored as research; it is the standard the helper follows (`authority: official`, rank 1, cited here only).

## Decisions

Taken by the owner (`requirement.md` § Owner decision, 2026-12-20), recorded, not re-opened:

- `X-Crowdsec-Appsec-Uri` carries origin-form (path + query) from a new getter on `clientrequest.Request`; `Scheme()` stays.
- The bouncer adds `; Secure` to relayed `user_cookies` when `req.Scheme() == "https"` and the cookie has no `Secure`, whatever CrowdSec version answers.
- The real e2e stack moves to `crowdsecurity/crowdsec:v1.8.3`, single version, and the whole AppSec domain passes on it.
- No issue is opened on crowdsecurity/crowdsec.

Chosen seams (this phase):

- Origin-form getter: `OriginFormURI()` on `clientrequest.Request`, a snapshot taken in `New` like the other getters, built as `(&url.URL{Path, RawPath, RawQuery}).RequestURI()` from the inbound `URL`. Never reads `URL.Scheme`, `URL.Host`, or `Request.Host`.
- `pkg/appsec/query.go:251` sets the header from `req.OriginFormURI()`.
- `AbsoluteURL()`, the `absoluteURL` field and func are removed (no caller left); `TestAbsoluteURL_*` become `TestOriginFormURI_*`.
- Secure rule: a small unexported helper in `pkg/bouncer` next to the relay, called once per `user_cookies` entry in `handleAppsecResponseServeHTTP`. Detection by attribute parsing, not substring.
- Unit proof: `assertChallengeCookieSecure` stub always returns a cookie without `Secure`; new raw-header cases prove no doubling, case-insensitive detection, no stripping, no false positive on a value that contains `Secure`.
- e2e: bump `docker-compose.test.yml:646` to `v1.8.3`; update comments in `origin_scheme.Tests.ps1`, `e2e-origin-scheme-grant.yaml`, `appsec.Tests.ps1:41`; assertions of `origin_scheme.Tests.ps1` stay and now prove the bouncer-added `Secure` on a real CrowdSec. All four Pester domains run on v1.8.3 locally in implement and in CI on the PR.
- Live specs modified in propose: `core_plugin_appsec_client` (URI requirement), `core_plugin_clientrequest_inbound-request` (Purpose line + absolute-URL requirement replaced by origin-form), `core_plugin_appsec_bot-detection` (relay adds `Secure` under https), `build_e2e_pester_crowdsec-stack` (CrowdSec tag).

Rejected alternatives:

- Name the getter `RequestURI()`: rejected; `clientrequest.Request` embeds `*http.Request`, whose field `RequestURI` would be shadowed by the method, and `EstimatedSize` reads `r.RequestURI` as the field.
- Call `URL.RequestURI()` on the live request at query time: rejected; the package contract is constructor snapshots ("Later edits to Host, URL ... do not change them"), and the live `URL` of an absolute-form request carries scheme and host, which `RequestURI()` drops anyway only because `Opaque` is empty. Copying Path/RawPath/RawQuery into a fresh `url.URL` in `New` states the intent.
- Keep `AbsoluteURL()` for possible future use: rejected; no caller, and the live spec would keep a requirement nothing exercises (`skill:opd-commandments` dead code).
- Parse each cookie with `http.Response.Cookies()` and re-serialize with `Cookie.String()`: rejected; it rewrites CrowdSec's cookie and the Go 1.22 / yaegi `http.Cookie` has no `Partitioned` field, so CrowdSec's `SameSite=None; Secure; Partitioned` cookie would lose `Partitioned`. `http.ParseSetCookie` is Go 1.23+.
- Detect `Secure` with `strings.Contains(strings.ToLower(cookie), "secure")`: rejected; a value or another attribute (`v=Secure`, `Path=/secure`) would suppress the attribute.
- Strip `Secure` under http: rejected; the owner asked to add only, and CrowdSec's `SameSite=None` mode needs `Secure` (browsers reject `SameSite=None` without it).
- Allow `malformed_uri` with an `AllowProtocolError` pre_eval hook in the e2e AppSec configs: rejected; it hides the bug instead of fixing what the plugin sends, and operators would need the same hook.
- A CrowdSec version matrix in e2e: rejected by the owner (single version).

Live contract: `openspec/specs/core_plugin_appsec_client`, `openspec/specs/core_plugin_clientrequest_inbound-request`, `openspec/specs/core_plugin_appsec_bot-detection`, `openspec/specs/build_e2e_pester_crowdsec-stack`.

## Open questions

- Q: What name and shape does the origin-form getter on `clientrequest.Request` take?
  Rank: additive asked — adds one method and one snapshot field to an existing type, existing callers keep working; Owner decision 1 ("Add a method on `clientrequest.Request` for it")
  Decision: assumed — `OriginFormURI() string`, stored by `New` as `(&url.URL{Path: URL.Path, RawPath: URL.RawPath, RawQuery: URL.RawQuery}).RequestURI()` (empty path gives `/`, a valid `RawPath` is kept, `//x/y` stays a path). Nil `URL` gives `/`. Not `RequestURI()`, which would shadow the embedded `*http.Request` field that `EstimatedSize` reads. Same value for HTTP/1.1 origin-form, absolute-form (`URL.Host` set), and HTTP/2 (`:path`).
  By: explore

- Q: Does `AbsoluteURL()` become dead code, and is it removed with its tests?
  Rank: bounded asked — removes an exported getter with 1 non-test caller (`pkg/appsec/query.go:251`) and 3 tests (`pkg/clientrequest/zzz_request_test.go:93,105,120`), roots searched: all `*.go` in the worktree; requirement "Tests that pin today's absolute form": "keep if AbsoluteURL stays used elsewhere, else adapt"
  Decision: resolved — after the URI switch nothing calls it. Remove `AbsoluteURL()`, the `absoluteURL` field and helper, and their doc lines; replace `TestAbsoluteURL_*` with `TestOriginFormURI_*` (origin-form request, absolute-form request ignores scheme and host, query kept, encoded path keeps `RawPath`, frozen at `New`). Propose replaces the live requirement "Absolute client-facing URL uses constructor scheme" and the Purpose line of `core_plugin_clientrequest_inbound-request`.
  By: explore

- Q: How does the bouncer decide that a relayed cookie already carries `Secure`?
  Rank: additive asked — new unexported helper this change creates; Owner decision 2 ("the cookie does not already carry Secure")
  Decision: assumed — split the entry on `;`, skip the first segment (`name=value`), for each attribute take the text before the first `=`, trim spaces and tabs, and match `strings.EqualFold(name, "Secure")` (RFC 6265 §5.2). No substring search. When absent and `req.Scheme() == "https"`, trim trailing spaces and `;` and append `; Secure`. An empty or whitespace-only entry is relayed unchanged. CrowdSec does send `Secure` already: v1.8.3 `SameSite=None` mode always does (`knowledge/research/ext_crowdsec_appsec_request-uri/notes.md`).
  By: explore

- Q: Does the bouncer ever remove `Secure` from a relayed cookie (http scheme)?
  Rank: additive asked — behavior of the helper this change creates; Owner decision 2 says "add"
  Decision: resolved — no. Under http the entry is relayed unchanged, `Secure` included. Other attributes (SameSite, Domain, Path, Partitioned) are never rewritten (requirement § Out of scope).
  By: explore

- Q: Who owns the client-facing scheme the `Secure` decision reads?
  Rank: additive asked — reads an existing getter, no new derivation; Owner decision 2 (`req.Scheme() == "https"`)
  Decision: resolved — owner is `clientrequest.New` (`schemeOf`, trimmed whole-value `X-Forwarded-Proto` then TLS, `pkg/clientrequest/request.go:148`), already reused by the captcha gate (`pkg/captcha/gate.go:87`). The relay reads `req.Scheme()` and must not re-read `X-Forwarded-Proto` or `Request.TLS`. `X-Crowdsec-Appsec-Host` stays `Request.Host` (no host reconstruction).
  By: explore

- Q: Which relayed cookies get `Secure`?
  Rank: additive asked — one relay loop (`pkg/bouncer/bouncer_serve_appsec_verdict.go:84`, 1 reader of `UserCookies`, root `pkg/`); Owner decision 2 names `decision.UserCookies`
  Decision: assumed — every `user_cookies` entry on relay, not only `__crowdsec_challenge`. A cookie set on an https page being `Secure` is harmless, and CrowdSec builds all its cookies the same way. `Set-Cookie` inside `user_headers` stays skipped as today.
  By: explore

- Q: The image bump moves the stack of all four Pester domains. How is that proven?
  Rank: bounded asked — one image line (`tests/e2e/real/config/docker-compose.test.yml:646`) serves every domain; roots searched: `tests/e2e/real/config`, `.github/workflows`; Owner decision 3 and "Expected proof" (appsec domain + `waf_dual`, `waf_backoff`)
  Decision: assumed — implement runs `lapi`, `appsec`, `lifecycle`, and `modsec` locally on v1.8.3 (one stack at a time) and CI runs all four on the PR. A non-AppSec failure caused by v1.8.3 that a test or config adaptation fixes is fixed in this run and listed on the card; anything that needs product code outside this scope is written to `issues.md` and surfaced to the owner, not silently patched.
  By: explore

- Q: What does the unit proof of `Secure` look like now that the stub must not fake it?
  Rank: additive asked — tests this change writes; requirement § Expected proof ("cookies relayed from AppSec get `Secure` only under https and are not doubled") and § Tests that pin today's absolute form (`assertChallengeCookieSecure`)
  Decision: assumed — `assertChallengeCookieSecure` stub always returns `__crowdsec_challenge=e2e; Path=/; HttpOnly` (no `Secure`, URI ignored); existing matrix keeps https proto → Secure, TLS fallback → Secure, http proto with TLS → no Secure. New raw-header cases (count attribute tokens in the raw `Set-Cookie` string, since `http.Cookie.Secure` hides doubling): stub sends `; secure` under https → exactly one; stub sends `Secure` under http → kept; stub sends `v=Secure; Path=/Secure` under http → no `Secure` added and under https → one appended; two `user_cookies` → two headers, each handled. Plus `pkg/appsec` tests: URI header is origin-form for origin-form, absolute-form, HTTP/2, query, and `RawPath` requests (replaces `Test_appsecQuery_originFormURIUsesConstructorScheme`).
  By: explore

- Q: How do the e2e Secure test and the grant hook describe the new contract?
  Rank: additive asked — comment text in files the requirement names (§ Tests that pin today's absolute form: `origin_scheme.Tests.ps1` + `e2e-origin-scheme-grant.yaml`)
  Decision: resolved — rewrite both header comments: CrowdSec mints `__crowdsec_challenge` (no `Secure` on an origin-form URI with default SameSite Lax) and the bouncer adds `Secure` when the scheme is https. Assertions stay unchanged; on v1.8.3 the https case now proves the bouncer-added `Secure` end to end. `appsec.Tests.ps1:41` comment names 1.8.3. Docs describe the present (no "used to" wording).
  By: explore

- Q: The live Pester stack spec names CrowdSec `v1.8.0` and says tags match the examples, which is already false (e2e on v1.8.2, examples on v1.7.8 / v1.8.2, Traefik pin stale). What does this change do with it?
  Rank: bounded asked — 2 sentences in one live spec (`openspec/specs/build_e2e_pester_crowdsec-stack/spec.md:55,92`), enumerated; Owner decision 3 (move the stack to v1.8.3)
  Decision: assumed — propose updates the CrowdSec tag in both sentences to `v1.8.3`. The "match this tree's examples" clause and the Traefik tag are pre-existing drift outside this ask (examples are § Out of scope) and are logged as a note in `issues.md` with `knowledge/debt/2026-12-20-pester-stack-spec-image-pins.md`.
  By: explore
