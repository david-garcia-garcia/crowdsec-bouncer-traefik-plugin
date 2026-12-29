[Documentation](README.md) › CrowdSec decisions

# CrowdSec decisions

What a decision of CrowdSec is, who it applies to, and how it reaches the plugin. The check is on when the middleware has `lapiEnabled: true`, or names a LAPI connection. Its settings are in [Configuration › LAPI](configuration.md#lapi).

- [What a decision is](#what-a-decision-is)
- [LAPI modes](#lapi-modes)
    - [Which mode to use](#which-mode-to-use)
    - [stream](#stream)
    - [live](#live)
    - [none](#none)
    - [alone](#alone)
- [Cache](#cache)

## What a decision is

A CrowdSec decision says *who* (the scope, e.g. an IP) and *what to do* (the remediation, e.g. ban).

Supported scopes:

- `Ip`: the client IP.
- `Range`: an IP range (CIDR) that contains the client IP.
- Any other scope (country, ASN, username, …) read from a request header you configure in `bouncerDecisionScopeHeaders`.

`bouncerDecisionScopeHeaders` maps a CrowdSec **scope name** (the key) to the **request header** that holds the value (the value). The key also decides how the header is compared:

- `Country` (any case): two-letter ISO country code, case-insensitive. Cloudflare's `XX` and `T1` never match. Example headers: `CF-IPCountry`, or `X-IPCountry` from a geolocation middleware.
- `AS` (any case): ASN number. A leading `AS` (as in `AS13335`) is ignored. Example header: `CF-ASN`.
- Any other key (`username`, `session`, …): the header value, trimmed, compared exactly. The key must match the scope name stored in CrowdSec (`username` is not `user`).
- `Ip` and `Range` cannot be mapped to a header; they always use the client address.

```yaml
bouncerDecisionScopeHeaders:
  Country: X-IPCountry
  AS: CF-ASN
  username: X-User
```

The plugin does not geolocate. Header values are used as received, so they must come from something you trust: a CDN, a reverse proxy, or an earlier Traefik middleware such as [traefik-geoblock](https://github.com/david-garcia-garcia/traefik-geoblock). If visitors can set the header themselves, they can dodge or trigger these decisions. A complete example is in [examples/geoenrich-decisions](../examples/geoenrich-decisions/README.md). To also download those decisions in `stream` mode, see [Match a country or an ASN](how-to/country-or-asn.md).

The plugin remediates `ban` and `captcha` decisions as such. A decision of any other type (for example `throttle`) follows [`lapiRemediationFallback`](configuration.md#lapiremediationfallback): stored as a ban (default), stored as a captcha, or ignored. No type name gets special treatment, including `whitelist` and `allow`. These are not valid CrowdSec decision types, and using decisions to allow traffic is an inadequate way to manage whitelists: the LAPI stream is designed to say WHAT TO BLOCK, not WHAT TO ALLOW. To let traffic through, use CrowdSec parser whitelists or LAPI allowlists (`cscli allowlists`), which stop or expire decisions at the source. Background: upstream issue [#402](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/402) (point 1) and PR [#403](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/403) (point 1), fork PR [#198](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/198) (unknown types stored as a ban), upstream PR [#447](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/447) (configurable fallback; there `allow` is never stored, here it follows the fallback), and upstream PR [#433](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/433) (whitelist decisions as an allow; not followed here).

What the visitor gets for each one is in [What the visitor gets](how-it-works.md#what-the-visitor-gets). To change it for the community blocklist or another origin on one router, see [Show a community ban as a captcha](how-to/community-ban-as-captcha.md).

## LAPI modes

How the decisions of CrowdSec reach the plugin, and how fresh they are when a request arrives.

`lapiMode` goes on the middleware with `lapiEnabled: true`. The default is `live`; `stream` is recommended. The diagrams show LAPI answering; for what happens when it does not, see [When a dependency is down](failure-modes.md#lapi). HTTP 403 is the default ban status ([`bouncerRemediationStatusCode`](configuration.md#bouncerremediationstatuscode)). "Later checks" are the [checks that follow the decision](how-it-works.md#order-of-the-checks): rate limit, AppSec and ModSec.

### Which mode to use

`lapiMode` controls how the plugin gets decisions from LAPI.

| LAPI mode | How it works |
| --------- | ------------ |
| `stream`  | Downloads all decisions from LAPI and refreshes them on an interval. Requests are checked against memory only. **Recommended.** |
| `live`    | Asks LAPI about each new client IP and caches the answer for up to `lapiDefaultDecisionSeconds` (default 60). The default when `lapiMode` is not set. |
| `none`    | Asks LAPI on every request. No cache. |
| `alone`   | Like `stream`, but downloads the community blocklist directly from CAPI. No local CrowdSec needed. |

`stream` is recommended:

- Requests never wait on LAPI; decisions are refreshed every 60 seconds by default (`lapiUpdateIntervalSeconds`).
- Expect around 20 MB of memory for a full decision stream, community blocklist included.
- The plugin still sends usage metrics to LAPI every `lapiMetricsUpdateIntervalSeconds` (set it to `0` to turn metrics off).

To run AppSec without any decision lookup, set `lapiEnabled: false` and `appsecEnabled: true` (see [AppSec only](middleware-architecture.md#appsec-only)).

### stream

Sync the decision list from LAPI every [`lapiUpdateIntervalSeconds`](configuration.md#lapiupdateintervalseconds) (default 60). The first download is the full list; later ones carry only what was added or deleted. The request path hits cache only, so a new decision applies after the next refresh.

![Animated diagram. The plugin downloads the decisions from LAPI every 60 seconds into its cache, and checks each request against the cache only. A ban answers 403. Without a decision, the request goes on.](../.assets/diagrams/mode-stream.svg)

### live

Ask LAPI on a cache miss, then store that IP's result, banned or clean, for [`lapiDefaultDecisionSeconds`](configuration.md#lapidefaultdecisionseconds) (default 60), or until the decision ends if that is sooner. While the result is cached, requests from that IP do not call LAPI, so a new ban on a client seen as clean takes up to that long to apply.

![Animated diagram. When an IP is not in the cache, the plugin asks LAPI and stores the answer, a ban or no decision, for lapiDefaultDecisionSeconds. While it is cached, LAPI is not called.](../.assets/diagrams/mode-live.svg)

### none

Every request asks LAPI and waits for the answer. No decision cache: a new or deleted decision applies on the next request.

![Animated diagram. The plugin asks LAPI on every request. A ban answers 403. Without a decision, the request goes on, and nothing is stored.](../.assets/diagrams/mode-none.svg)

### alone

Like stream, but the list comes from the CrowdSec Central API (CAPI), every two hours (`lapiUpdateIntervalSeconds` is ignored). No local CrowdSec: it needs `lapiCapiMachineId` and `lapiCapiPassword` instead of `lapiKey` (see [examples/standalone-mode](../examples/standalone-mode/README.md)). A failed refresh, including a failed CAPI login at startup, is retried after 60 seconds; see [Failure modes](failure-modes.md#lapi).

![Animated diagram. The plugin downloads the community blocklist from the CrowdSec Central API every two hours into its cache, and checks each request against the cache only.](../.assets/diagrams/mode-alone.svg)

## Cache

The cache keeps CrowdSec decisions so the plugin does not ask LAPI on every request.

- **`stream` / `alone`**: the full decision list is kept in memory. Redis is supported but not recommended here: it adds a network hop for data already refreshed on an interval, and decisions that arrive while Redis is down [are lost](failure-modes.md#the-lapi-redis-cache).
- **`live`**: each client's answer (banned, captcha, or clean) is kept for `lapiDefaultDecisionSeconds` (default 60), or until the decision ends if that is sooner. A new ban on a client cached as clean applies when that answer expires. With several Traefik replicas, a shared Redis lets them reuse each other's answers, as long as the middleware that connects to LAPI has the same LAPI address, `lapiKey`, `lapiMode`, `lapiDefaultDecisionSeconds`, `lapiRemediationFallback`, decision filters and `lapiRedis...` settings on all of them. See [Configuration › Redis cache](configuration.md#redis-cache) and [examples/redis-cache](../examples/redis-cache/README.md).
- **`none`**: no cache.

When the Redis cache cannot be read, see [The LAPI Redis cache](failure-modes.md#the-lapi-redis-cache).

Solved captchas are not stored in this cache; they are remembered with a signed cookie on the visitor's browser, or [by IP in a Redis of their own](captcha.md#cookie-or-ip).
