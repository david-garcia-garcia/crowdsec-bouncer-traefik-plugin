[Documentation](README.md) › LAPI modes

# LAPI modes

How the decisions of CrowdSec reach the plugin, and how fresh they are when a request arrives.

`lapiMode` goes on the middleware with `lapiEnabled: true`. The default is `live`; `stream` is recommended. The diagrams show LAPI answering; for what happens when it does not, see [When a dependency is down](failure-modes.md#lapi). HTTP 403 is the default ban status ([`bouncerRemediationStatusCode`](configuration.md#bouncerremediationstatuscode)). "Forwarding this HTTP Request" stands for the [checks that follow the decision](how-it-works.md#order-of-the-checks) (rate limit, AppSec, ModSec) and then your application.

- [Which mode to use](#which-mode-to-use)
- [stream](#stream)
- [live](#live)
- [none](#none)
- [alone](#alone)
- [Cache](#cache)

## Which mode to use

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

## stream

Sync the decision list from LAPI every [`lapiUpdateIntervalSeconds`](configuration.md#lapiupdateintervalseconds) (default 60). The first download is the full list; later ones carry only what was added or deleted. The request path hits cache only, so a new decision applies after the next refresh.

> Cache synchronization every lapiUpdateIntervalSeconds

```mermaid
sequenceDiagram
    participant TraefikPlugin
    participant CrowdsecLAPI
    TraefikPlugin->>CrowdsecLAPI: What are the current decisions
    destroy CrowdsecLAPI
    CrowdsecLAPI->>TraefikPlugin: Here is the list
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Store this list
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Done
```

> A ban decision exists in cache

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Yes a ban decision
    destroy TraefikPlugin
    TraefikPlugin->>User: No, HTTP 403
```

> No decision in cache

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Nothing, all good!
    destroy TraefikPlugin
    TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
    Webserver->>User: HTTP Response
```

## live

Ask LAPI on a cache miss, then store that IP's result, banned or clean, for [`lapiDefaultDecisionSeconds`](configuration.md#lapidefaultdecisionseconds) (default 60), or until the decision ends if that is sooner. While the result is cached, requests from that IP do not call LAPI, so a new ban on a client seen as clean takes up to that long to apply.

> A ban decision exists in CrowdsecLAPI but not in cache

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
    PluginCache-->>TraefikPlugin: This IP is not in the cache
    create participant CrowdsecLAPI
    TraefikPlugin-->>CrowdsecLAPI: Does the User IP has a crowdsec decision ?
    destroy CrowdsecLAPI
    CrowdsecLAPI-->>TraefikPlugin: Yes a ban Decision
    TraefikPlugin-->>PluginCache: Store the information for this IP for lapiDefaultDecisionSeconds
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Done
    TraefikPlugin->>User: No, HTTP 403
```

> No decision in CrowdsecLAPI, and the IP is not in cache

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
    PluginCache-->>TraefikPlugin: This IP is not in the cache
    create participant CrowdsecLAPI
    TraefikPlugin-->>CrowdsecLAPI: Does the User IP has a crowdsec decision ?
    destroy CrowdsecLAPI
    CrowdsecLAPI-->>TraefikPlugin: Nothing, all good!
    TraefikPlugin-->>PluginCache: Store the information for this IP for lapiDefaultDecisionSeconds
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Done
    TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
    Webserver->>User: HTTP Response
```

## none

Every request asks LAPI and waits for the answer. No decision cache: a new or deleted decision applies on the next request.

> A ban decision exists in CrowdsecLAPI

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant CrowdsecLAPI
    TraefikPlugin-->>CrowdsecLAPI: Does the User IP has a Crowdsec Decision ?
    destroy CrowdsecLAPI
    CrowdsecLAPI-->>TraefikPlugin: Yes a ban Decision
    TraefikPlugin->>User: No, HTTP 403
```

> No decision in CrowdsecLAPI

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant CrowdsecLAPI
    TraefikPlugin-->>CrowdsecLAPI: Does the User IP has a crowdsec decision ?
    destroy CrowdsecLAPI
    CrowdsecLAPI-->>TraefikPlugin: Nothing, all good!
    destroy TraefikPlugin
    TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
    Webserver->>User: HTTP Response
```

## alone

Like stream, but the list comes from the CrowdSec Central API (CAPI), every two hours (`lapiUpdateIntervalSeconds` is ignored). No local CrowdSec: it needs `lapiCapiMachineId` and `lapiCapiPassword` instead of `lapiKey` (see [examples/standalone-mode](../examples/standalone-mode/README.md)). A failed refresh, including a failed CAPI login at startup, is retried after 60 seconds; see [Failure modes](failure-modes.md#lapi).

> Cache synchronization every 2 hours to the Crowdsec Central API

```mermaid
sequenceDiagram
    participant TraefikPlugin
    participant CrowdsecCAPI
    TraefikPlugin->>CrowdsecCAPI: What are the current decisions from CAPI
    destroy CrowdsecCAPI
    CrowdsecCAPI->>TraefikPlugin: Here is the list
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Store this list
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Done
```

> A ban decision exists in cache

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Yes a ban decision
    destroy TraefikPlugin
    TraefikPlugin->>User: No, HTTP 403
```

> No decision in cache

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a crowdsec decision ?
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Nothing, all good!
    destroy TraefikPlugin
    TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
    Webserver->>User: HTTP Response
```

## Cache

The cache keeps CrowdSec decisions so the plugin does not ask LAPI on every request.

- **`stream` / `alone`**: the full decision list is kept in memory. Redis is supported but not recommended here: it adds a network hop for data already refreshed on an interval.
- **`live`**: each client's answer (banned, captcha, or clean) is kept for `lapiDefaultDecisionSeconds` (default 60), or until the decision ends if that is sooner. A new ban on a client cached as clean applies when that answer expires. With several Traefik replicas, a shared Redis lets them reuse each other's answers. See [Configuration › Redis cache](configuration.md#redis-cache) and [examples/redis-cache](../examples/redis-cache/README.md).
- **`none`**: no cache.

When the Redis cache cannot be read, see [The LAPI Redis cache](failure-modes.md#the-lapi-redis-cache).

Solved captchas are not stored in this cache; they are remembered with a signed cookie on the visitor's browser.
