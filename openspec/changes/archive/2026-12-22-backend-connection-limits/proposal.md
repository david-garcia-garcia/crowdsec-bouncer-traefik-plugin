## Why

AppSec and LAPI calls had no maximum of open connections, and kept only 10 of them. Under load the rest were closed after each call and dialed again, until Traefik ran out of local ports or the calls timed out. The admission gate then opened and, with the default `passthrough`, AppSec stopped inspecting requests. Measured with the plugin compiled into Traefik 3.8.3 on 2 cores: 94 to 99% of the requests failed the AppSec check at 1,500 clients (15,000 requests per second). The rate-limit Redis had a fixed pool of 8 connections, which is a ceiling of about 1,500 requests per second with 5 ms of network delay.

## What Changes

- New settings `appsecMaxConnections` (128), `lapiMaxConnections` (128), `modsecMaxConnections` (128) and `rateLimitRedisMaxConnections` (64): the most connections open to that service at once. All of them are kept for reuse. The minimum is 1.
- ModSecurity goes from at most 100 connections with 10 kept to 128, all kept.
- Documentation: a "Scalability and performance" section with "Yaegi vs compiled", "Plan for load" and "Connections and load".

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `core_plugin_middleware_config-validation`: ADDED "Connection limits are one positive number per leg"; MODIFIED the rate-limit validation list.
- `core_plugin_appsec_client`, `core_plugin_lapi_connection`, `core_plugin_modsecurity_client`, `core_plugin_ratelimit_client`: ADDED the cap; the identity requirements list the new setting.
- `core_plugin_lapi_reclaim-key`: MODIFIED the LAPI ownership key.

## Impact

- Code: `pkg/configuration`, `pkg/appsec`, `pkg/lapi`, `pkg/modsecurity`, `pkg/ratelimit`, `plugin.go`. New test package `pkg/connectiontest`.
- Operators: no config change is needed. A service behind Traefik can see up to 128 connections per replica (64 for Redis) that stay open between requests.
