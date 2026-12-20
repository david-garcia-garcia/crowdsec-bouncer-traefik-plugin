# Delivery

## Motivation
For every request it forwards to AppSec, the plugin set `X-Crowdsec-Appsec-Uri` to an absolute URL (`scheme://host/path?query`). It was built that way so CrowdSec would mark the `__crowdsec_challenge` cookie `Secure` under https, because CrowdSec decides that flag from the scheme of the URI it parses.

CrowdSec v1.8.3 parses that header with `url.ParseRequestURI` and treats any URI that carries a scheme as a protocol error (`malformed_uri`, "unexpected scheme"). Unless a `pre_eval` hook resolved the request first, the AppSec runner drops it: the bouncer receives a WAF block and LAPI gets an alert. So on v1.8.3 every AppSec request with an absolute URI is dropped as `malformed_uri`, benign traffic included. Measured on the real e2e stack with the plugin unchanged and only the CrowdSec image moved from `v1.8.2` to `v1.8.3`: 6 of 17 real e2e cases in `appsec.Tests.ps1` and `origin_scheme.Tests.ps1` failed with 403 instead of 200/404 (benign request, challenge page, visitor with a valid challenge cookie, 404 on an allowed challenge path, LAPI-disabled route, AppSec rate-limit budget). CrowdSec logged `protocol error malformed_uri (unexpected scheme "http"), dropping request` 59 times. The origin-scheme cases only passed because their grant hook answers before the protocol-error check.

Upstream hit and fixed the same bug: issue https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/462 and PR https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/463 ("send the AppSec URI in origin-form").

Sending a path-only URI fixes the drop but creates a second gap: CrowdSec then sees no scheme and, in its default `SameSite=Lax` mode, stops setting `Secure` on `__crowdsec_challenge`, so https visitors would get a challenge cookie that also travels over plain http. Left alone, any operator who upgrades CrowdSec to v1.8.3 has every AppSec-protected route answer 403, and a path-only fix without bouncer-side `Secure` would weaken the challenge cookie.

Priority: P1 — on the current CrowdSec release every AppSec-protected request is dropped today, so production routes serve 403 to legitimate traffic.

## Implementation
`clientrequest.New` now snapshots an origin-form request URI instead of the absolute URL: it builds a fresh `url.URL` from only `Path`, `RawPath`, and `RawQuery` of the inbound URL and stores its `RequestURI()`. That keeps a valid encoded path (`/a%2Fb`), turns an empty path into `/`, keeps `//x/y` a path, and gives the same value for HTTP/1.1 origin-form, absolute-form, and HTTP/2 targets. `OriginFormURI()` exposes it, and AppSec `Query` copies it onto `X-Crowdsec-Appsec-Uri`; `X-Crowdsec-Appsec-Host` still carries `Request.Host`. `AbsoluteURL()` had no other caller and is removed.

The `Secure` guarantee moves into the bouncer. When it relays an AppSec envelope, each `user_cookies` entry goes through `relayedAppsecCookie(entry, req.Scheme() == "https")`, which appends `; Secure` only when the client scheme is https and the entry has no `Secure` attribute. Detection reads attribute names (each `;` segment after the first, cut at `=`, trimmed, case-insensitive), so `v=Secure` or `Path=/Secure` do not count, an existing `Secure` is never doubled or removed, and nothing else in the cookie is rewritten. The scheme comes from the existing constructor-owned token that the captcha gate cookie already uses, so this holds whatever CrowdSec version answers.

The real e2e stack runs `crowdsecurity/crowdsec:v1.8.3`; the origin-scheme Pester cases now prove the bouncer-added `Secure` end to end. A research note pins the v1.8.3 source behind the parse, the drop order, and the cookie flag.

## What this changes
**Operators.** AppSec works against CrowdSec v1.8.3 with no configuration change; a CrowdSec rule that reads the host or scheme from the request URI sees a path-only URI, and the host stays on `X-Crowdsec-Appsec-Host`.
**Admin users.** None.
**Developers.** `clientrequest.Request.AbsoluteURL()` is replaced by `OriginFormURI()`, and cookies relayed from AppSec get `Secure` from the bouncer under https instead of from CrowdSec.
**End users.** Behind CrowdSec v1.8.3, benign requests and AppSec challenge pages are served instead of a 403, and under https the relayed challenge cookie carries `Secure`.
