[Documentation](README.md) › LAPI modes in detail

# CrowdSec modes

How this plugin fetches decisions and what happens on a request. [Concepts](concepts.md#lapi-modes) compares the four values of `lapiMode` and says which one to use; this page is the sequence for each path. The [AppSec](#appsec) and [Captcha](#captcha) paths at the end are not values of `lapiMode`.

`lapiMode` goes on the middleware with `lapiEnabled: true`. The default is `live`; `stream` is recommended. The diagrams show LAPI answering; for what happens when it does not, see [When a dependency is down](failure-modes.md#lapi). HTTP 403 is the default ban status ([`bouncerRemediationStatusCode`](configuration.md#bouncerremediationstatuscode)). "Forwarding this HTTP Request" stands for the [checks that follow the decision](how-it-works.md#order-of-the-checks) (rate limit, AppSec, ModSec) and then your application.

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

## appsec

Not a `lapiMode`: AppSec is turned on with `appsecEnabled: true` and works with any mode, after the decision check. The diagrams show it alone, with `lapiEnabled: false` (see [AppSec only](middleware-architecture.md#appsec-only)): the plugin skips IP decisions and sends the HTTP request to CrowdSec AppSec.

> The request is detected as malicious

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant CrowdsecAppSec
    TraefikPlugin-->>CrowdsecAppSec: Is this request malicious ?
    destroy CrowdsecAppSec
    CrowdsecAppSec-->>TraefikPlugin: Yes I think so
    destroy TraefikPlugin
    TraefikPlugin->>User: No, HTTP 403
```

> The request is not detected as malicious

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant CrowdsecAppSec
    TraefikPlugin-->>CrowdsecAppSec: Is this request malicious ?
    destroy CrowdsecAppSec
    CrowdsecAppSec-->>TraefikPlugin: No I don't think so
    destroy TraefikPlugin
    TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
    Webserver->>User: HTTP Response
```

## Captcha

Not a `lapiMode`: this is what a captcha decision does in any of them. The visitor gets a challenge page. After the provider accepts the answer, the plugin sets a signed cookie, `crowdsec_captcha_gate`, and redirects the visitor to the same URL. That browser is not challenged again for `captchaGracePeriodSeconds` (default 24 hours). By default the cookie only works from the IP that solved the captcha (`captchaGateBindIp`). Nothing is stored in the decision cache.

```mermaid
sequenceDiagram
    participant User
    participant TraefikPlugin
    User->>TraefikPlugin: Can I access that webpage
    create participant PluginCache
    TraefikPlugin-->>PluginCache: Does the User IP has a Crowdsec Decision ?
    destroy PluginCache
    PluginCache-->>TraefikPlugin: Yes a Captcha Decision
    TraefikPlugin->>User: Please complete this captcha
    User->>TraefikPlugin: Fine, done!
    create participant ProviderCaptcha
    TraefikPlugin-->>ProviderCaptcha: Is the validation OK ?
    destroy ProviderCaptcha
    ProviderCaptcha-->>TraefikPlugin: Yes
    TraefikPlugin->>User: Signed cookie, and HTTP 302 to the same URL
    User->>TraefikPlugin: Same request, with the cookie
    Note over TraefikPlugin: Captcha decision, but the cookie is valid
    destroy TraefikPlugin
    TraefikPlugin->>Webserver: Forwarding this HTTP Request from User
    Webserver->>User: HTTP Response
```
