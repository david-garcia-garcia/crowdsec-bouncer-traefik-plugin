[Documentation](../README.md) › [How-to](README.md) › Wait for the decisions at startup

# Wait for the decisions at startup

In `stream` and `alone`, Traefik starts serving while the first decision download is still running. Until that download ends, a client without a known decision passes, even with `bouncerLapiFailureAction: ban`, which only applies after a download has failed. [`lapiStreamStartupWaitSeconds`](../configuration.md#lapistreamstartupwaitseconds) makes Traefik wait for that first download before it serves any route of the new configuration:

```yaml
lapiEnabled: true
lapiMode: stream
lapiStreamStartupWaitSeconds: 20
```

Set it on the middleware that connects to LAPI. The default, `0`, does not wait.

## What happens during the wait

- Traefik applies a configuration as a whole. While the middleware waits, **no route** of that configuration is served, including routes that do not use the plugin: Traefik answers 404.
- A failed download is tried again a second later, so a CrowdSec that starts together with Traefik is picked up as soon as it answers. An attempt that gets neither an answer nor a refusal, for example behind a firewall that drops packets, only fails after [`lapiStreamTimeout`](../configuration.md#lapistreamtimeout) (60 seconds by default).
- The wait ends with the first download that succeeds. Every request then finds the decisions in place.
- If the time runs out first, Traefik serves the routes anyway. The plugin logs WARN `crowdsec stream startup wait timed out`, and clients without a known decision get [`bouncerLapiFailureAction`](../configuration.md#bouncerlapifailureaction) (default `ban`) until a download succeeds. With `lapiUpdateMaxFailure: -1` they pass.
- The limit counts once per middleware with `lapiEnabled: true`, however many routers use it. Several such middlewares wait one after another, even on the same LAPI: if LAPI does not answer, their limits add up.

Choose a limit longer than a normal full download, plus the time CrowdSec needs to start if both start together.

## Configuration reloads

The plugin only waits again when it has to download the decisions from zero, for example after a change of `lapiHost`. The previous routes keep serving during that wait, with the decisions they already have: these are not refreshed until the new configuration is in place.

Keep all the limits together below [`reclaimGraceSeconds`](../configuration.md#reclaimgraceseconds) (default 30), or raise it. Traefik releases the connections of the previous configuration before it builds the next one, and the plugin closes them after that time. With the [Redis cache](../failure-modes.md#the-lapi-redis-cache), the previous routes then get `bouncerLapiRedisFailureAction` (default `ban`) until the wait ends. The plugin logs WARN `crowdsec stream startup wait is not shorter than reclaimGraceSeconds` when one limit alone is too long.

## Kubernetes probes

A pod must not receive traffic while its routes are not there. Traefik's own `/ping` does not tell: it can answer 200 before the routes of the Kubernetes provider are loaded, because Traefik serves `/ping` from a separate, internal configuration. The first row is what a Kubernetes cluster shows. Behavior measured with Traefik v3.8.3 while a middleware was waiting:

| | `/ping` | The routes | A route `/ready` declared next to them |
| --- | --- | --- | --- |
| The routes reach Traefik after its internal configuration | **200** | 404 | 404 |
| Both reach Traefik together | 404 | 404 | 404 |
| Reload with routes already loaded | 200 | the previous ones answer | 200 |

So give the readiness probe a route of its own. It comes from the same provider as the application routes, and Traefik starts serving it at the same moment as them.

**1. The route.** It sends `/ready` to `ping@internal`, on the `traefik` entrypoint, which the chart does not expose outside the cluster:

```yaml
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: ready
  namespace: traefik
spec:
  entryPoints:
    - traefik
  routes:
    - kind: Rule
      match: Path(`/ready`)
      services:
        - kind: TraefikService
          name: ping@internal
```

**2. The probes**, in the values of the [Traefik Helm chart](https://github.com/traefik/traefik-helm-chart):

```yaml
deployment:
  readinessPath: /ready
startupProbe:
  httpGet:
    path: /ready
    port: 8080
  periodSeconds: 2
  failureThreshold: 60
```

- **Readiness on `/ready`** keeps the pod out of the Service until the routes are loaded. It still fails while Traefik shuts down, as `/ping` does.
- **The startup probe** holds back the other two probes until `/ready` answers. Without it, the liveness probe can restart the pod during the wait, because `/ping` may answer 404 until the configuration is applied: the chart's defaults allow about 20 to 30 seconds. `periodSeconds` × `failureThreshold` (120 seconds here) must be longer than all the limits of `lapiStreamStartupWaitSeconds` together, plus the time Traefik needs to download the plugin and start. When it runs out, Kubernetes restarts the container.
- **Liveness stays on `/ping`**, the chart's default. Do not point it at `/ready`: a deleted route would restart every pod.

`port: 8080` is the port of the `traefik` entrypoint in the chart (`ports.traefik.port`).

Things to know:

- `/ready` says that the wait is over, not that CrowdSec answered. A pod whose limit ran out becomes Ready, and `bouncerLapiFailureAction` decides. That way a CrowdSec outage does not stop Traefik from being deployed.
- Create the route in the same provider as the application routes. With `Ingress` resources for the applications and an `IngressRoute` for `/ready`, two providers are involved, and `/ready` can answer first.
- Create the `IngressRoute` before or together with the change of the probes. Without the route, no new pod becomes Ready.
- The middleware is only built when a loaded router uses it. If no router does, nothing waits. The same goes for an application whose Service has no ready endpoints: Traefik leaves its route out, `/ready` can answer without it, and the wait happens when the application comes up. No request reaches that application unchecked meanwhile.
- With a rolling update, the old pods keep serving until the new ones are Ready.

## Check it

While a pod starts:

```bash
kubectl -n traefik get pods -w
```

The pod shows `0/1` during the wait and `1/1` after it. To see the limit run out, set `lapiHost` to an address that does not answer on a test installation: the pod becomes Ready after the limit, with the WARN line above in its log.
