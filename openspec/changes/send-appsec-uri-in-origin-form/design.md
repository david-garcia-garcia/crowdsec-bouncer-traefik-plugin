## Context

See proposal.md (Why). Three units are involved:

- `clientrequest.New` (`pkg/clientrequest/request.go`) owns every per-request snapshot: client address, scheme token (`schemeOf`: trimmed whole-value `X-Forwarded-Proto`, then TLS), host name, and today the absolute URL. Its only consumer of the absolute URL is `pkg/appsec/query.go` (`newAppsecForwardRequest`, `X-Crowdsec-Appsec-Uri`).
- `handleAppsecResponseServeHTTP` (`pkg/bouncer/bouncer_serve_appsec_verdict.go`) is the one reader of `decision.UserCookies`. It writes each entry as its own `Set-Cookie`, unchanged. Allow and captcha verdicts never relay cookies.
- `pkg/captcha/gate.go` already sets `Secure` on its own gate cookie from `req.Scheme()`. The relay rule follows the same owner.

CrowdSec facts (v1.8.3 tag, `knowledge/research/ext_crowdsec_appsec_request-uri/`): `url.ParseRequestURI` plus a scheme check marks a URI with a scheme `malformed_uri`; the inband runner drops it unless a `pre_eval` hook answered first or allowed protocol errors. `__crowdsec_challenge` gets `Secure` only when the parsed URI scheme is `https`, or always in the `SameSite=None` mode (with `Partitioned`).

Constraints: the plugin runs under Yaegi with Go 1.22 (no `http.ParseSetCookie`, no `http.Cookie.Partitioned`).

## Goals / Non-Goals

**Goals:**
- The URI header is accepted by CrowdSec v1.8.3 and still carries everything CrowdSec rules match on (path, encoded path, query).
- A relayed AppSec cookie is `Secure` under https whatever CrowdSec version answers, without touching anything else in the cookie.
- The real e2e stack proves both on CrowdSec v1.8.3.

**Non-Goals:**
- Rewriting SameSite, Domain, Path, or Partitioned on relayed cookies, or removing `Secure` under http.
- Changing `X-Crowdsec-Appsec-Host` (stays `Request.Host`) or the captcha gate cookie.
- A CrowdSec version matrix, example compose tags, or the stale Traefik pin in the Pester stack spec (`knowledge/debt/2026-12-20-pester-stack-spec-image-pins.md`).

## Decisions

1. **`OriginFormURI()` snapshot on `clientrequest.Request`.** `New` stores `(&url.URL{Path: u.Path, RawPath: u.RawPath, RawQuery: u.RawQuery}).RequestURI()` from the inbound `URL`; a nil `URL` stores `/` (`New` needs a non-nil request). `RequestURI()` uses `EscapedPath()`, so a valid `RawPath` (`/a%2Fb`) keeps its spelling, an empty path becomes `/`, and `//x/y` stays a path because the fresh `url.URL` has no host or opaque part. The same value comes out for HTTP/1.1 origin-form, absolute-form, and HTTP/2 `:path`.
   - Alternative: name it `RequestURI()`. Rejected: `Request` embeds `*http.Request`; the method would shadow the field `RequestURI` that `EstimatedSize` reads.
   - Alternative: call `URL.RequestURI()` on the live request inside `Query`. Rejected: the package contract is constructor snapshots (later edits to `URL` do not change them), and an absolute-form live `URL` carries scheme and host; a fresh `url.URL` built from the three fields says what is kept.
2. **Remove `AbsoluteURL()`, its field, and `absoluteURL()`.** No caller is left after the header switch. The live requirement goes with it (REMOVED in the delta). Keeping an unexercised getter would keep a contract nothing proves.
3. **`Query` sets `X-Crowdsec-Appsec-Uri` from `req.OriginFormURI()`.** No other header changes.
4. **One unexported helper in `pkg/bouncer`, next to the relay, called once per `user_cookies` entry.** Shape: `relayedAppsecCookie(entry string, secure bool) string`; the caller passes `req.Scheme() == "https"`. Rules:
   - empty or whitespace-only entry, or `secure` false → return the entry unchanged;
   - split on `;`, skip the first segment (`name=value`), for each other segment take the text before the first `=`, trim spaces and tabs, compare `strings.EqualFold(name, "Secure")` (RFC 6265 §5.2) → found: return unchanged;
   - otherwise trim trailing spaces, tabs, and `;`, then append `; Secure`.
   The scheme comes from the `clientrequest` owner; the helper does not read `X-Forwarded-Proto` or `Request.TLS`.
   - Alternative: parse with `http.Response.Cookies()` and re-serialize with `Cookie.String()`. Rejected: it rewrites CrowdSec's cookie, and Go 1.22 `http.Cookie` has no `Partitioned`, so the `SameSite=None; Secure; Partitioned` cookie would lose `Partitioned`. `http.ParseSetCookie` is Go 1.23+.
   - Alternative: `strings.Contains(strings.ToLower(entry), "secure")`. Rejected: a value or attribute value (`v=Secure`, `Path=/secure`) would suppress the attribute.
   - Alternative: only `__crowdsec_challenge`. Rejected: CrowdSec builds every relayed cookie the same way, and `Secure` on a cookie set from an https page is harmless.
5. **Unit proof moves the `Secure` source into the bouncer.** The stub AppSec in `pkg/bouncer/zzz_dual_cookie_secure_test.go` stops reading the URI and always returns a cookie without `Secure`; the existing matrix (https proto, TLS fallback, http proto with TLS) keeps its expectations. New raw-header cases count attribute tokens in the raw `Set-Cookie` string (`http.Cookie.Secure` hides doubling). `pkg/appsec` and `pkg/clientrequest` tests cover origin-form, absolute-form, HTTP/2, query, and encoded-path requests.
6. **Real e2e on CrowdSec v1.8.3, one image line.** `tests/e2e/real/config/docker-compose.test.yml` serves all four Pester domains, so implement runs `lapi`, `appsec`, `lifecycle`, and `modsec` locally (one stack at a time) and CI runs them on the PR. `origin_scheme.Tests.ps1` assertions stay; on v1.8.3 they prove the bouncer-added `Secure` end to end. Comments in that file, in `e2e-origin-scheme-grant.yaml`, and in `appsec.Tests.ps1` describe the present: CrowdSec mints the cookie, the bouncer adds `Secure` under https.
   - Alternative: an `AllowProtocolError` `pre_eval` hook in the e2e AppSec configs. Rejected: it hides the bug, and every operator would need the same hook.
7. **Live Purpose of `core_plugin_clientrequest_inbound-request` is edited in this change.** OpenSpec ignores Purpose on a delta; the Purpose named the AppSec URI as a scheme consumer, which is no longer true.

## Risks / Trade-offs

- [A CrowdSec rule or hook matched on `req.URL.Host` or `req.URL.Scheme` from the URI] → Host is still sent on `X-Crowdsec-Appsec-Host`; the e2e AppSec configs filter on `req.URL.Path` only. Operators with host-based rules on the URI would see an empty host: CrowdSec's own protocol example sends origin-form, so that is the documented contract.
- [CrowdSec v1.8.3 differs from v1.8.2 in something else a Pester file asserts] → all four domains run on v1.8.3 in implement and CI. A non-AppSec failure a test or config fixes is fixed in this run and listed on the card; anything that needs product code outside this scope goes to `issues.md`.
- [Stale `crowdsec-config-test` volume hides acquisition after the image bump] → run `docker compose ... down -v` before the first v1.8.3 run; `build_e2e_real.md` already names this trap. CI boots a fresh stack per job.
- [A relayed cookie already carries an attribute named like `Secure` with a value (`Secure=1`)] → treated as present (name before `=` matches); browsers treat it as Secure too (RFC 6265 ignores the value).

## Migration Plan

No operator migration: no configuration change, and CrowdSec v1.8.2 accepts origin-form. Rollback is a revert of the plugin version.
