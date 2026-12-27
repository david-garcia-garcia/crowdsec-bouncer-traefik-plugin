# Inbound request

## Language

**Inbound request**:
One `clientrequest.Request`: the live `*http.Request` plus the client address GetRemoteIP already chose plus the constructor-owned scheme token plus the host name plus the origin-form request URI. Callers keep the parameter name `req`. Address, scheme, OriginFormURI, and Hostname are snapshots from `New`.
_Avoid_: Wrapper, Context, renaming `req` to `client`; a bag for scopes, origin, or captcha state; `context.Value`

**Scheme token**:
The constructor-owned `http` or `https` on that value. Trimmed whole-value `X-Forwarded-Proto` EqualFold `http` or `https` wins; else TLS non-nil → `https`, else `http`.
_Avoid_: `URL.Scheme`, comma-split proto, `wss` as a set proto, hop re-check, writing scheme onto the live request

**OriginFormURI**:
The origin-form request URI captured by `New`: the escaped path of `URL` (a valid encoded spelling such as `/a%2Fb` is kept), `/` when the path is empty, plus `?` and the raw query when there is one. Never a scheme or a host, whatever the request target form (origin-form, absolute-form, HTTP/2 `:path`). Nil `URL` gives `/`.
_Avoid_: `URL.String()` or `URL.RequestURI()` on the live request as the AppSec URI, a method named `RequestURI` (it would shadow the embedded `*http.Request` field `EstimatedSize` reads)

**Hostname**:
`Host` in lower case, without the port (when `net.SplitHostPort` succeeds) and without one trailing dot: `EXAMPLE.com.:443` → `example.com`, `[2001:DB8::1]:443` → `2001:db8::1`. Host names are case-insensitive (RFC 4343) and Traefik routes `Host()` the same way, so every spelling that reaches the router reads the same.
_Avoid_: `req.Host`, `net.SplitHostPort`, or `strings.ToLower` in a consumer; a second host normalizer

## Overview

Construct once in `ServeHTTP` after `pkg/ip.GetRemoteIP`. Captcha gate Secure, AppSec relayed-cookie Secure, and AppSec `X-Crowdsec-Appsec-Uri` consume this value. The package imports neither bouncer, captcha, nor appsec. GetRemoteIP hop walking stays on `core_plugin_ip.md`.

## How to use

- After `GetRemoteIP`, call `clientrequest.New(httpReq, remoteIP, ipAddr)`. Keep the name `req`.
- When `ipAddr` is non-nil, `New` stores a copy and `IPAddrString()` is `ipAddr.String()`. When it is nil, `IPAddrString()` stays the raw extract for fail logs. `IPType()` is `ip.FamilyOfIP` of that parsed address. `IPAddr()` and `IPAddrString()` are that one address.
- Do not assign `IPAddrString`, `IPAddr`, scheme, OriginFormURI, or Hostname after construction. Do not write scheme onto the live `*http.Request`.
- Pass `req` into captcha `ServeHTTP` / `Check` / `Validate` / `setGateCookie` and AppSec `Query`. Do not pass a parallel `remoteIP` string.
- Estimate dropped bytes with `req.EstimatedSize()` at drop time. Do not read `Body`. Do not call `httputil.DumpRequest` or `Request.Write`.
- Leave path-only captcha helpers (`IsCustomResourceRequest`, `HasChallengeMarker`) on `*http.Request`.
- Read the host name with `req.Hostname()`: `httprule` host conditions (`Match`, `Matching`, `Fold`), the rate-limit `host` key and bucket conditions (`Charge`), `captcha.RequestDomain` for the captcha and ban pages, and `gateCookieDomainFor` for the captcha gate cookie `Domain`. AppSec and ModSec forward `req.Host` unchanged: the WAF sees what the client sent.
- AppSec copies `OriginFormURI()` onto `X-Crowdsec-Appsec-Uri`. The captcha redirects read it through `sameOriginLocation`, which reduces leading slashes to one; `OriginFormURI()` itself keeps `//x/y` as the client sent it. The AppSec relay reads `req.Scheme()` to add `Secure` to relayed cookies. Do not rebuild proto-then-TLS in captcha or AppSec. Do not copy GetRemoteIP hop trust into those packages.

## Pattern snippet

```go
remoteIP, ipAddr, err := ip.GetRemoteIP(httpReq, b.trustedHops, b.forwardedCustomHeader, b.forwardedHeadersInsecure)
req := clientrequest.New(httpReq, remoteIP, ipAddr)
decision, err := appsecClient.Query(req, pol)
```

## Key files

- `pkg/clientrequest/request.go`
- `pkg/bouncer/bouncer.go`
- `pkg/captcha/gate.go`
- `pkg/appsec/query.go`
- `pkg/bouncer/bouncer_serve_appsec_verdict.go`

## Gotchas

- A set proto `http` with TLS set is scheme `http` (cookie not Secure): a set proto wins over TLS.
- `wss`, empty, `https,http`, `Forwarded`, `Front-End-Https`, `X-Forwarded-Protocol`, `X-Scheme`, and `URL.Scheme` are not a set proto. TLS non-nil then `https`, else `http`.
- An absolute-form request target (`GET http://host/p?q HTTP/1.1`) fills `URL.Scheme` and `URL.Host`. OriginFormURI reads only `Path`, `RawPath`, and `RawQuery`, so it is `/p?q` for every target form.
- Later edits to `Host`, `URL`, or the passed `net.IP` do not change the snapshots `New` stored. `EstimatedSize` reads the live embed at call time (`RequestURI`, `Host`, `Header`, `ContentLength`).
- `EstimatedSize` adds `len(Host)` separately because the server lifts Host out of Header. It does not parse `:authority` or `X-Forwarded-Host`. `ContentLength == -1` adds nothing for the body; a value above 50 MiB counts 50 MiB for that part.
