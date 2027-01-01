[Documentation](README.md) › Share connections between routers

# Share connections between routers

Most installs need a single middleware with everything enabled: see [One middleware](#one-middleware-all-in-one). Read the rest of this page to protect several routers with different settings, or to use several CrowdSec engines. A **leg** is one check that needs a backend, as in [How a request is checked](how-it-works.md#legs).

- [The middleware that connects and the routers that use it](#the-middleware-that-connects-and-the-routers-that-use-it)
- [One middleware (all-in-one)](#one-middleware-all-in-one)
- [Shared connection, per-router settings](#shared-connection-per-router-settings)
- [Connections on a router with no backend](#connections-on-a-router-with-no-backend)
- [Several LAPI streams or CrowdSec engines](#several-lapi-streams-or-crowdsec-engines)
- [AppSec only](#appsec-only)
- [What lives where](#what-lives-where)
- [Connections across reloads](#connections-across-reloads)

## The middleware that connects and the routers that use it

Each leg has two switches, and they are independent:

| Leg | Connect and share | Use on this router |
| --- | ----------------- | ------------------ |
| LAPI | `lapiEnabled: true` | `bouncerEnabled: true` and `lapiInstanceName` |
| Rate limit | `rateLimitEnabled: true` | `bouncerEnabled: true` and `rateLimitInstanceName` |
| AppSec | `appsecEnabled: true` | `bouncerEnabled: true` and `appsecInstanceName` |
| ModSec | `modsecEnabled: true` | `bouncerEnabled: true` and `modsecInstanceName` |
| Captcha | `captchaEnabled: true` | `bouncerEnabled: true` and `captchaInstanceName` |

- **Connect.** A middleware with `*Enabled: true` opens the connection once and shares it under `*InstanceName`. The name defaults to the name Traefik gives the middleware, so a single middleware that connects and protects needs no names at all. That name includes the provider: `stream@file` for a middleware `stream` in the file provider, `<namespace>-<name>@kubernetescrd` for a Kubernetes CRD. A router that names the bare `stream` does not find that connection: set the instance name explicitly on the middleware that connects, or write the full name.
- **Use.** A middleware with `bouncerEnabled: true` checks the requests of its router with the connections it names, and leaves their `*Enabled` flags off. It does not repeat the host, the key or the interval.
- **Both.** One middleware can connect and protect its own router, as in the [all-in-one setup](#one-middleware-all-in-one).
- **Only connect.** With `bouncerEnabled: false`, the middleware lets every request of its router through, and still shares its connections. Hold such connections on a router of their own: see [Connections on a router with no backend](#connections-on-a-router-with-no-backend).

Names are per leg: the LAPI, rate-limit, AppSec, ModSec and captcha connections can all be called `shared` without conflict. Two middlewares that share the same leg under the same name conflict: the first one loaded keeps the name, and the second one fails to load with the ERROR log `crowdsec instance name taken` (with `leg` and `instanceName`).

On a router, a leg runs only when the router names it:

| On the router | What happens to that leg |
| ------------- | ------------------------ |
| No instance name for the leg, and the middleware does not connect it | The leg does not run on this router. |
| A name some loaded middleware shares | The leg runs with that connection. |
| A name no loaded middleware shares (a typo, an owner not loaded yet, an owner removed) | The leg runs without a connection: LAPI, AppSec and ModSec apply their failure action, the captcha becomes a ban, the rate limit lets the request through. The router logs WARN `crowdsec bouncer connection unavailable` (`crowdsec bouncer rate limit owner unavailable` for the rate limit) once, with `instanceName`. See [The connection is not there](failure-modes.md#the-connection-is-not-there). |

![Animated diagram. In one Traefik process, the routers /api and /admin share a LAPI client and an AppSec client, both connected to CrowdSec engine A. The router /tenant-b uses its own LAPI client, connected to engine B.](../.assets/diagrams/shared-connections.svg)

Unless they show the full path, the examples below are entries of `http.middlewares` in Traefik's dynamic configuration (file provider), and `bouncer` is the plugin name from the static configuration. Attach each middleware to its router with `middlewares:`. The settings involved are listed in [Configuration › Connections and sharing](configuration.md#connections-and-sharing).

To check a setup, look for one INFO line per connection at startup: `crowdsec lapi instance started`, `crowdsec appsec instance started`, and so on, with `traefikName` and `instanceName`. A misspelled instance name logs nothing for LAPI, AppSec, ModSec and the captcha: set `bouncerRemediationHeadersCustomName` on a new router and look at its first responses.

## One middleware (all-in-one)

No instance names needed: the middleware connects and protects on its own.

```yaml
api-crowdsec:
  plugin:
    bouncer:
      appsecEnabled: true
      appsecKey: "..."
      bouncerEnabled: true
      lapiEnabled: true
      lapiHost: crowdsec:8080
      lapiKey: "..."
      lapiMode: stream
```

## Shared connection, per-router settings

`cs` connects to LAPI and AppSec and shares both as `shared`. `cs-admin` reuses them and only adds its own setting.

```yaml
cs:
  plugin:
    bouncer:
      appsecEnabled: true
      appsecInstanceName: shared
      appsecKey: "..."
      bouncerEnabled: true
      lapiEnabled: true
      lapiHost: crowdsec:8080
      lapiInstanceName: shared
      lapiKey: "..."
      lapiMode: stream
cs-admin:
  plugin:
    bouncer:
      appsecInstanceName: shared
      bouncerEnabled: true
      bouncerRemediationHeadersCustomName: x-crowdsec
      lapiInstanceName: shared
```

## Connections on a router with no backend

If you prefer the connections to live in a middleware that protects nothing, set `bouncerEnabled: false` on it. Traefik only loads a middleware that is attached to a router, so give it a router of its own that needs no backend: the built-in `noop@internal` service (it answers every request with HTTP 418) and a rule no visitor sends.

```yaml
http:
  routers:
    crowdsec-holders:
      rule: Host(`crowdsec-holders.invalid`)
      service: noop@internal
      middlewares:
        - cs-holders
  middlewares:
    cs-holders:
      plugin:
        bouncer:
          appsecEnabled: true
          appsecInstanceName: shared
          appsecKey: "..."
          bouncerEnabled: false
          lapiEnabled: true
          lapiHost: crowdsec:8080
          lapiInstanceName: shared
          lapiKey: "..."
          lapiMode: stream
```

The routers you protect then use `bouncerEnabled: true` with `lapiInstanceName: shared` and `appsecInstanceName: shared`, as `cs-admin` does above.

Why a router of its own, and not one of your application routers:

- **A router whose service cannot be built never loads its middlewares.** A missing service or invalid TLS options leave the connection unpublished until the next configuration change. `noop@internal` always builds.
- **On Docker, a router only exists while its container runs and, if the container has a healthcheck, while it is healthy** (unless `providers.docker.allowEmptyServices=true`). Holding the connections on an application container ties every router that uses them to that one container.
- **Traefik loads each provider's routers as soon as that provider reports them; it does not wait for the others.** Instance names work across providers, but a router from another provider can take requests before the holder is loaded, and those requests get the failure action. Keep the holder in the same provider as the routers that use it.

Inside one configuration, the order does not matter: Traefik builds every router before any of them takes a request.

## Several LAPI streams or CrowdSec engines

CrowdSec tracks one stream per combination of **bouncer API key and the IP Traefik connects from**. Two LAPI connections with the same key from the same Traefik interfere with each other: a change that one downloads is not sent to the other, so each can miss decisions. The plugin logs WARN `crowdsec lapi stream collision` when two of its middlewares use the same `lapiHost` and `lapiKey`. It does not detect two connections that authenticate only with the same client certificate. Each separate stream needs its own bouncer key (and its own host if it is another engine).

This includes two connections to the same engine with different [decision filters](configuration.md#lapiorigins) (`lapiOrigins`, `lapiScenariosContaining`, `lapiScenariosNotContaining`): create one bouncer key for each distinct filter. Routers that need the same filter can share one connection by its instance name.

Give each connection its own name, and point each protecting middleware at the one it should use:

```yaml
cs-a:
  plugin:
    bouncer:
      bouncerEnabled: true
      lapiEnabled: true
      lapiHost: crowdsec-a:8080
      lapiInstanceName: engine-a
      lapiKey: "key-a"
      lapiMode: stream
cs-b:
  plugin:
    bouncer:
      bouncerEnabled: true
      lapiEnabled: true
      lapiHost: crowdsec-b:8080
      lapiInstanceName: engine-b
      lapiKey: "key-b"
      lapiMode: stream
app-a:
  plugin:
    bouncer:
      bouncerEnabled: true
      lapiInstanceName: engine-a
app-b:
  plugin:
    bouncer:
      bouncerEnabled: true
      lapiInstanceName: engine-b
```

`app-a` and `app-b` run in the same Traefik but see different decisions. The same pattern works for two streams from one engine, using two bouncer keys.

## AppSec only

No decision lookup; only the WAF. Set no `lapiInstanceName` either, or the router looks for that LAPI connection. Without a LAPI connection, the blocks of this router are not reported in CrowdSec's metrics.

```yaml
waf:
  plugin:
    bouncer:
      appsecEnabled: true
      appsecHost: crowdsec:7422
      appsecKey: "..."
      bouncerEnabled: true
      lapiEnabled: false
```

## What lives where

Settings of a connection live on the middleware that connects. Settings that decide what happens to a request live on each router, even when the connection is shared, so two routers on the same connection can behave differently.

| Leg | On the middleware that connects | On each router that uses it |
| --- | ------------------------------- | --------------------------- |
| LAPI | `lapiHost`, `lapiKey`, `lapiMode`, intervals, timeouts, `lapiMaxConnections`, `lapiUpdateMaxFailure`, TLS, `lapiStreamScopes`, the [decision filters](configuration.md#lapiorigins) `lapiOrigins`, `lapiScenariosContaining` and `lapiScenariosNotContaining`, the CAPI credentials of `alone`, the [Redis cache](configuration.md#redis-cache), `lapiRemediationFallback`, `lapiUnhealthyBackOffPeriodSecs` (and the backoff state, `live` and `none`) | `bouncerLapiFailureAction`, `bouncerLapiBackOffAction`, `bouncerLapiObserveOnly`, `bouncerLapiRedisFailureAction`, `bouncerDecisionScopeHeaders`, `bouncerOriginBasedDecisionRemap`, and `lapiDefaultDecisionSeconds` for the answers this router caches in `live` mode |
| Rate limit | Redis, and the **whole policy**: `rateLimitBuckets`, `rateLimitAlgorithm`, `rateLimitStatusCode`, `rateLimitResponseHeaders`, `rateLimitQuotaHeaders`, `rateLimitFailureAction`, `rateLimitBackOffAction`, `rateLimitSyncRate`, `rateLimitUnhealthyBackOffPeriodSecs` (and the backoff state) | The name and `bouncerRateLimitObserveOnly`: each router counts under its own middleware name, and serves its own captcha |
| AppSec | `appsecHost`, `appsecKey`, timeout, `appsecMaxConnections`, `appsecBodyLimit`, `appsecBodyReadTimeout`, TLS, `appsecUnhealthyBackOffPeriodSecs` (and the backoff state), `appsecQueueEnabled` | `bouncerAppsecFailureAction`, `bouncerAppsecBackOffAction`, `bouncerAppsecObserveOnly` |
| ModSec | `modsecUrl`, timeout, `modsecMaxConnections`, `modsecBodyLimit`, `modsecBodyReadTimeout`, `modsecUnhealthyBackOffPeriodSecs` (and the backoff state), `modsecQueueEnabled` | `bouncerModsecFailureAction`, `bouncerModsecBackOffAction`, `bouncerModsecObserveOnly` |
| Captcha | Provider, keys, template, `captchaGracePeriodSeconds`, `captchaGateMode`, `captchaGateSecret`, `captchaGateBindIp`, `captchaRedis*` (and the backoff state), the siteverify timeout | Whether this router has a captcha at all |

On every router, whatever it connects: `bouncerEnabled`, `bouncerActionRules`, `bouncerClientTrustedIps`, the forwarded-header settings, `bouncerBanFilePath`, `bouncerRemediationStatusCode`, `bouncerRemediationHeadersCustomName`, `bouncerObserveOnly`, `bouncerTraceHeadersCustomName`.

The rate limit is the exception to the rule: its failure action, status code and buckets are the policy, so they live on the middleware that connects. A router that uses the policy does not read its own `rateLimit*` settings.

## Connections across reloads

Traefik builds every middleware again on each configuration reload. The plugin keeps connections across reloads so that a reload does not reconnect to CrowdSec, drop the LAPI decisions in memory, or reset a backoff gate.

- **Nothing changed in the connection settings.** The same connection is reused. Renaming only `*InstanceName` keeps it too.
- **A connection setting changed** (host, key, mode, timeout, body limit, backoff cooldown, buckets, Redis settings, …). A new connection opens, and the routers that use the name switch to it at once. The old one closes after [`reclaimGraceSeconds`](configuration.md#reclaimgraceseconds) (default 30). A new connection starts with a closed backoff gate. LAPI decisions already in memory carry over when only a timeout, an interval, TLS or a limit changed; a different host, scheme, path, key, CAPI credentials, mode, Redis cache, `lapiStreamScopes`, decision filter (`lapiOrigins`, `lapiScenariosContaining`, `lapiScenariosNotContaining`), `lapiDefaultDecisionSeconds` or `lapiRemediationFallback` starts from an empty list and downloads it again. Changing only a router's failure or backoff action does not open a new connection.
- **The middleware that connects is gone from the configuration.** Routers keep using its last connection until `reclaimGraceSeconds` runs out, then the leg has no connection (see the table above). During that time a `stream` or `alone` connection still answers from the decisions it holds, but does not refresh them.
- **The middleware is still there, with `*Enabled: false`.** Routers lose the connection at once.
- **Right after Traefik starts or reloads**, a router can take requests before the middleware that connects is loaded, for example when the two come from different providers. Until it is, a request that needs LAPI, AppSec or ModSec gets that leg's failure action (by default, LAPI bans and the WAFs let through), a captcha becomes a ban, and the rate limit counts nothing (see [The connection is not there](failure-modes.md#the-connection-is-not-there)). [Connections on a router with no backend](#connections-on-a-router-with-no-backend) shows how to keep that window short.

`reclaimGraceSeconds` is read once per Traefik process: the first value loaded applies.
