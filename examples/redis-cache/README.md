# Example
## With Redis as an external shared cache

In `live` mode the plugin keeps each LAPI answer for `lapiDefaultDecisionSeconds` (60 seconds by default), in memory. With several Traefik replicas, a shared Redis lets them reuse each other's answers. With one Traefik, or in `stream` mode, the memory cache is enough: see [Cache](../../docs/decisions.md#cache).

The middleware that connects to LAPI must be configured to use the Redis instance:
```yaml
  lapiEnabled: true
  lapiRedisEnabled: true
  lapiRedisHost: "redis-secure:6379"
  lapiRedisPassword: FIXME
```
Here **redis-secure** is the hostname of a container located in the same network as Traefik and **6379** is the default port of Redis. The password must match `--requirepass` in the Redis command. Leave `lapiRedisPassword` out for a Redis without a password.

When Redis cannot be read, requests are banned by default. Change this with [`bouncerLapiRedisFailureAction`](../../docs/configuration.md#bouncerlapiredisfailureaction).

## Run it

You need Docker with Compose, `make`, and free ports 80 and 8080.

From the repository root:
```bash
make run_cacheredis
```

```bash
curl -i http://localhost/redis-secure
```

You should get a 200. On the first start, CrowdSec needs some time to download its collection, and requests get a 403 until it answers.

Then list the keys the plugin wrote. They expire after 60 seconds:
```bash
docker exec redis-secure redis-cli -a FIXME --scan
```

## Stop it

```bash
docker compose -f examples/redis-cache/docker-compose.yml down -v
```
