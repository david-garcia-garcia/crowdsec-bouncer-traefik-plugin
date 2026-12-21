# Trusted-IP lookup

## Language

**Trusted-IP Checker**:
The pool built from `BouncerForwardedHeadersTrustedIPs` or `BouncerClientTrustedIPs`. `Contains` / `ContainsIP` answer whether an address is in that pool.
_Avoid_: Range index, LAPI decision value, geolocation

**IP lookup helper**:
Vendored utilities Helper (`github.com/david-garcia-garcia/traefik-middleware-utilities/iplookup`). `New` builds an empty set; `AddCIDR` inserts a CIDR with metadata; `Contains` is membership plus longest prefix length. Trusted-IP Checker passes empty metadata. Range MAY store the blob remediation string as metadata on each of the two trees.
_Avoid_: range-index as a request-path walk, per-CIDR cache key, `InNetwork` (one network), `pkg/iplookup`, `IsContained`, `storedByCIDR`

**IPv4-mapped CIDR**:
A parseable CIDR whose network `To4()` is non-nil and whose mask `bits` is 128 (for example `::ffff:0:0/96`). It is the IPv4 prefix of length `ones-96` that `net.IPNet.Contains` uses.
_Avoid_: native IPv6 CIDR, a mapped prefix `ParseCIDR` already rewrote to native IPv6

**GetRemoteIP**:
The owner of the client address for a request. Unless `BouncerForwardedHeadersInsecure` is true, requires the host from `req.RemoteAddr` to be in the trusted-hop pool before honoring forwarded headers; when the pool is empty or the peer is untrusted, returns `RemoteAddr` only. Otherwise walks the custom forwarded header most-recent-first against the trusted-hop pool, then the host of `RemoteAddr` when every hop is trusted or the header is empty. When the flag is true, skips the checker and returns the whole trimmed header (no hop walk), or the `RemoteAddr` host when that header is absent, empty, or whitespace-only. Also yields that address as `net.IP` when parseable. A chosen text that is not an IP returns that text and `ErrUnparseableClient`. A `RemoteAddr` that is not `host:port` returns an error and an empty string. ServeHTTP answers either error with HTTP 502.
_Avoid_: parsing `RemoteAddr` on the connection, a second X-Forwarded-For walk, Traefik ipstrategy as a second owner

**IPv6 zone ID**:
An RFC 4007 scoped-address suffix on an IPv6 literal (`%eth0`, `%12`).
_Avoid_: zone index as a second address; IPv4 `%` suffix as a zone

## Overview

Use `pkg/ip.NewChecker` for trusted hop and trusted client lists. The Checker stores those CIDRs in the utilities `iplookup` Helper. Stream/alone Range uses two Helpers on the LAPI Client (ban set, captcha set), not Checker. Use `ip.InNetwork` when the question is one CIDR (blob line parse). Do not parse `RemoteAddr` in the helper; classify `GetRemoteIP`.

## How to use

- Build each trusted list once per middleware instance: `configuration.ValidateParams` builds both pools through `configuration.NewTrustedIPCheckers` and returns them as `TrustedIPCheckers`; `plugin.go` passes them to `bouncer.New`, which stores them and builds none. Tests that call `bouncer.New` directly build the pools with `NewTrustedIPCheckers`.
- Resolve the client address with `GetRemoteIP` (server/trusted-hop pool + custom header). Pass that string and `ipAddr` into `clientrequest.New` (`core_plugin_clientrequest_inbound-request.md`). Keep the name `req`. Then `ContainsIP` on `req.IPAddr()` for the client pool. Do not parse `RemoteAddr` again. Do not parse the chosen string again for trusted-client membership. Do not assign `IPAddrString` after `New`. Do not add scopes or origin to the inbound request.
- On the request path, call `ContainsIP` on the parsed GetRemoteIP address. `Contains` remains for string callers. Do not walk a CIDR slice beside the helper.
- Call `HostCIDR` to format a parseable bare address as `/32` or `/128` before `AddCIDR`.
- Range stream/alone membership reuses two Helpers on the LAPI Client (`AddCIDR(network, remediation)` then `Contains` metadata). Checker stays `AddCIDR(cidr, "")`. Do not put Range in Checker. Do not put ban and captcha on one LPM tree.
- One-CIDR questions (`InNetwork`) live in `pkg/ip/network.go`, not in Checker.
- Mask a parsed address to its network with `MaskPrefix(ipAddr, ipv4Prefix, ipv6Prefix)` (`pkg/ip/network.go`). An IPv4-mapped IPv6 address counts as IPv4; a prefix of 0 returns the address unchanged; nil stays nil. The rate-limit `ip` key part calls it on `req.IPAddr()` (`core_plugin_ratelimit.md`). Do not re-parse the client string to mask it.
- Classify an already-parsed address with `FamilyOfIP` for usage-metrics `ip_type`. Keep `Family` / `FamilyOfHostOrCIDR` for decision values. Do not parse `RemoteAddr`.

## Pattern snippet

```go
trusted, err := configuration.ValidateParams(&config, log) // builds each list once
route, err := bouncer.New(next, name, &config, trusted, subscriptions, log)
ok := trusted.Client.ContainsIP(req.IPAddr())
```

## Key files

- `pkg/ip/checker.go`
- `pkg/ip/network.go`
- `vendor/github.com/david-garcia-garcia/traefik-middleware-utilities/iplookup/`
- `pkg/bouncer/bouncer.go`
- `pkg/configuration/configuration.go` (`TrustedIPCheckers`, `NewTrustedIPCheckers`, `ValidateParams`)

## Gotchas

- `Contains` prefix length is for longest-match callers. Checker is boolean any-match (`AddCIDR(cidr, "")`).
- Trusted-IP insert leaves metadata empty. Range ban and captcha are two Helpers, not one payload tree. A Range hit reads metadata from the winning prefix; do not re-parse `storedByCIDR`.
- Invalid CIDR fails `NewChecker` / `AddCIDR`. The error names the config key and the entry once: `NewChecker` keeps only the wrapped `*net.ParseError`, because the `iplookup` error quotes the CIDR and that parse error names it again.
- Building the `iplookup` trie is slow under yaegi: 16.8 ms for 955 entries against 0.23 ms compiled (about 73x), and about 10.7x upstream's slice under yaegi. That cost is paid per instance (`knowledge/debt/2026-12-21-iplookup-trie-build-under-yaegi.md`).
- `0.0.0.0/0` is IPv4 only; `::/0` is IPv6 only. A shared radix root would mark `/0` on both families.
- An IPv4-mapped CIDR (`To4()` non-nil and mask `bits==128`, such as `::ffff:0:0/96`) remaps to IPv4 prefix `ones-96` on the v4 root. Do not walk `ones` from bit 0 on the v6 root. Membership matches `net.IPNet.Contains` (IPv4 and IPv4-mapped hit; native IPv6 miss). `AddCIDR` does not reject a parseable mapped CIDR.
- On the default path, `BouncerForwardedHeadersTrustedIPs` does double duty: it gates whether `GetRemoteIP` reads the header at all, and it skips hops inside the header. A catch-all pool passes the gate and then makes every hop trusted, so `getIP` returns the empty string and the address falls back to `RemoteAddr` — the named header is silently ignored.
- `BouncerForwardedHeadersInsecure` is the defer-to-Traefik mode: it skips the socket-peer gate and hop walk. `bouncer.New` then defaults the header to `X-Real-Ip` when `BouncerForwardedHeadersCustomName` is still `X-Forwarded-For`. Safe only when the Traefik entrypoint already sanitizes that header. It is still wrong behind an upstream that does not set `X-Real-Ip`, such as Cloudflare, where the header ends up holding the edge address.
- `parseIP` (shared by `Contains`, `GetRemoteIP`, `getIP`, and `InNetwork`) strips an IPv6 RFC 4007 zone (`%eth0`, `%12`) when the prefix contains `:`, then calls `net.ParseIP`. The public string stays as received; the yielded `net.IP` is zone-free. A hop that still has brackets (`[fe80::1%eth0]`) stays unparseable. IPv4 with `%` stays unparseable. `NewChecker` pool entries and `Family` / `FamilyOfHostOrCIDR` still use `net.ParseIP` on the raw string (a zoned pool entry fails construction).
