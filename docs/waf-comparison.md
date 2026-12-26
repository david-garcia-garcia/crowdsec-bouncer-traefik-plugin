[Documentation](README.md) › Compare the WAFs under load

# Compare the WAFs under load

The plugin can send requests to CrowdSec AppSec, and to an [OWASP CRS sidecar](modsecurity.md) that runs on nginx, Apache or Coraza. They differ in how many requests they inspect at once, in what a large request does to the others, and in how much memory they need. This page compares them, lists the settings that change it, and gives a starting size for each.

## Which one to choose

AppSec and the CRS sidecar are not alternatives: they run different rules, and the plugin can use both. AppSec runs a short list of rules for known attacks. CRS inspects every field of the request with hundreds of generic rules, so it costs far more CPU.

| | Choose it when | Watch out for |
| --- | --- | --- |
| **CrowdSec AppSec** | You want virtual patching at a low cost | It inspects **one request at a time** until you set [`routines`](#crowdsec-appsec) |
| **Coraza** (CRS) | You start from nothing: it answered the most requests per second of the three | Memory with large bodies. Set [`GOMEMLIMIT`](#coraza) |
| **nginx** (CRS) | Memory is short, or bodies are small | One large body stops the small requests behind it for **seconds** |
| **Apache** (CRS) | You already have ModSecurity v2 rules, or small requests must stay fast next to large ones | Use the **Debian** image. The Alpine one is about [4 to 5 times slower](#apache) under load |

Whatever you choose, **the CPU decides the throughput**. One inspection of a 10 KB form takes 30 to 55 ms of one CPU with CRS, and one of 100 KB takes 0.3 to 0.6 s. No setting removes that cost.

## How each one works

| | CrowdSec AppSec | Coraza | nginx | Apache |
| --- | --- | --- | --- | --- |
| Inspections at once, by default | **1** in the whole process | No limit | 1 per worker process, and one worker per CPU | 400: 16 processes of 25 threads |
| The rest wait in | CrowdSec | Nowhere: all share the CPU | The worker that has their connection | Apache, for a free thread |
| A large body delays small requests | A little | A little | **A lot** | Hardly |
| The client leaves during an inspection | It finishes | It finishes | It finishes | It finishes |
| Memory with 128 bodies of 100 KB | 0.1 GB | 2.0 GB | 0.2 GB | 2.3 GB |

**None of them stops when the client leaves.** 200 calls were cut before their answer, and the WAF spent 89 to 105% of the CPU that inspecting all of them takes. A call that reaches [`modsecHttpTimeout`](configuration.md#modsechttptimeout) or [`appsecHttpTimeout`](configuration.md#appsechttptimeout) is the same: the plugin stops waiting, but the WAF goes on. In overload, a WAF can therefore work on more requests than the plugin has connections, and use more memory than the table shows.

This is also what their source code does:

- **AppSec** puts each request in a channel that `routines` runners read, and does not check whether the caller is still there ([`config.go`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.3/pkg/acquisition/modules/appsec/config.go), [`appsec_runner.go`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.3/pkg/acquisition/modules/appsec/appsec_runner.go)).
- **Coraza** inspects in the goroutine of each request, with no limit and no check of the request context ([`coraza.go`](https://github.com/corazawaf/coraza-caddy/blob/v2.7.1/coraza.go)).
- **nginx** runs the inspection inside the worker's event loop, without threads. Until it ends, that worker does nothing else ([`ngx_http_modsecurity_access.c`](https://github.com/owasp-modsecurity/ModSecurity-nginx/blob/master/src/ngx_http_modsecurity_access.c)).
- **Apache** inspects in the thread of each request, and ModSecurity does not check whether the connection was closed ([`mod_security2.c`](https://github.com/owasp-modsecurity/ModSecurity/blob/v2/master/apache2/mod_security2.c)).

## Settings and starting values

### What each setting changes

| Setting | If you raise it | If you lower it | Start with |
| --- | --- | --- | --- |
| **Plugin:** `modsecMaxConnections`, `appsecMaxConnections` | More requests at the WAF at once: more memory there, and no more throughput once its CPUs are busy | The rest wait in Traefik. Too low leaves the WAF idle | The default for small requests, 4 × CPUs of the WAF for large bodies |
| **Plugin:** `modsecHttpTimeout`, `appsecHttpTimeout` | Slow inspections get their verdict, and visitors wait longer | More requests end in the failure action, and the WAF still finishes them | Well over the time of your largest body |
| **AppSec:** `routines` | More inspections at once, up to the number of CPUs. Above that, nothing more | One slow request delays all the others | The number of CPUs |
| **Coraza:** `GOMEMLIMIT` | More memory before Go cleans up harder | Less memory. Too low spends the CPU on cleaning up | 80% of the memory of the container |
| **nginx:** `NGINX_WORKER_PROCESSES` | More inspections at once, more memory, and longer slow answers when there are more workers than CPUs | Fewer inspections at once: a large body blocks a larger share of the requests | The CPUs the container may use |
| **nginx:** `reuseport` | On: the workers share the connections better, with about 30% more answers for few clients | Off: some workers stay idle | On |
| **Apache:** Debian or Alpine image | – | – | Debian |
| **Apache:** `MaxRequestWorkers`, `ThreadsPerChild` | More inspections at once: more memory, no more throughput once the CPUs are busy | Requests wait for a free thread | The defaults, and limit it with `modsecMaxConnections` |

Not measured, but expected from how the software works: the timeouts, the connection limit set in the plugin, a `GOMEMLIMIT` that is too low, fewer nginx workers than CPUs, and the thread settings of Apache. The sections below have the measurements of the others.

### Connections from the plugin

[`modsecMaxConnections`](configuration.md#modsecmaxconnections) and [`appsecMaxConnections`](configuration.md#appsecmaxconnections) (`128` by default) are the most requests one Traefik replica sends at once. It is the only limit for Coraza, which has none of its own.

- **Small requests:** the default is fine.
- **CRS and bodies of 10 KB or more:** more calls at once than CPUs do not raise the throughput, they only make each one wait longer and use memory. Start with **4 × the CPUs of the WAF, divided by the Traefik replicas**. With nginx, first apply [`reuseport`](#nginx).
- **Check it against the timeout.** If the WAF is full, the last call waits about this long, and it has to be well under `modsecHttpTimeout`:

```text
wait = connections × CPU time of one inspection / CPUs of the WAF
```

With 128 connections, bodies of 100 KB on Coraza (0.34 s) and 4 CPUs, that is 10.9 s: over the default timeout of 10 s. With 16 connections it is 1.4 s. The rest wait in Traefik, and that wait counts towards the timeout too, so a WAF that is too small still fails. See [Connections and load](connections.md).

### CrowdSec AppSec

| Setting | Where | Default | What it does |
| --- | --- | --- | --- |
| **`routines`** | AppSec acquisition file | `1` | Requests inspected at once. **Set it to the number of CPUs of CrowdSec** |
| `body_read_timeout` | AppSec acquisition file | `1s` | Time to receive the body. Raise it if Traefik is far away |

```yaml
source: appsec
listen_addr: 0.0.0.0:7422
appsec_config: crowdsecurity/appsec-default
routines: 4
labels:
  type: appsec
```

With 4 CPUs, 128 clients:

| `routines` | GET | 10 KB form | Memory |
| ---: | ---: | ---: | ---: |
| 1 (default) | 9,273/s | 5,092/s | 87 MB |
| 2 | 15,966/s | 8,197/s | 95 MB |
| **4** | **20,868/s** | **10,155/s** | 98 MB |
| 8 | 20,406/s | 8,739/s | 112 MB |

### Coraza

| Setting | Where | Default | What it does |
| --- | --- | --- | --- |
| `modsecMaxConnections` | The plugin | `128` | The only limit on inspections at once |
| **`GOMEMLIMIT`** | Environment | No limit | Memory that Go tries not to exceed. **Set it to about 80% of the memory of the container** |
| `GOMAXPROCS` | Environment | The CPU limit of the container | CPUs that Go uses. Leave it alone |

With 128 bodies of 100 KB at once, `GOMEMLIMIT=1GiB` lowered the peak from 2.0 GB to 1.0 GB, with about the same throughput (11/s and 12/s). It is a target, not a hard limit. Under overload with clients that leave, Coraza has gone over 5 GB, and a container without limits was killed for lack of memory: give it a memory limit.

### nginx

| Setting | Where | Default | What it does |
| --- | --- | --- | --- |
| `NGINX_WORKER_PROCESSES` | Environment | `auto` | Inspections at once. `auto` counts the CPUs of the **host**, not the CPU limit of the container |
| `WORKER_CONNECTIONS` | Environment | `1024` | Open connections per worker. Not a limit on inspections |
| **`reuseport`** | `listen` in [inspect-only.conf](../examples/modsecurity/crs-nginx/inspect-only.conf) | Off | Spreads new connections over the workers |

**The connections do not spread evenly.** Each one stays with the worker that accepted it, so some workers have a line while others have nothing to do. With 4 CPUs and 8 or 16 clients, six runs each:

| | 10 KB forms, lowest to highest | Average |
| --- | ---: | ---: |
| Default | 45 to 98/s | 71/s |
| **`listen 8080 default_server reuseport;`** | 71 to 102/s | **94/s** |
| `NGINX_WORKER_PROCESSES=8` | 70 to 96/s | 86/s |

**With a CPU limit** (Kubernetes `limits.cpu`, `docker run --cpus`), set `NGINX_WORKER_PROCESSES` to that number. With a limit of 2 CPUs on a host with 20 and 64 clients, that halved the memory (50 instead of 101 MB) and lowered the p99 from 4.4 to 2.7 s, with the same throughput.

### Apache

| Setting | Where | Default | What it does |
| --- | --- | --- | --- |
| **The image** | Image tag | – | Use `4.25.3-apache-202612220412-lts` (Debian), not `apache-alpine` |
| `modsecMaxConnections` | The plugin | `128` | The simplest way to limit the inspections at once |
| `ThreadsPerChild`, `ServerLimit`, `MaxRequestWorkers` | `conf/extra/httpd-mpm.conf` in the image | `25`, `16`, `400` | Threads per process, processes, and inspections at once. Read only if `httpd.conf` includes the file, and **the image comments that line out** |
| `WORKER_CONNECTIONS` | Environment | `400` | Meant to set `MaxRequestWorkers`, but it **has no effect** for the reason above. Set to 25, Apache still started all its 16 processes |

To make those settings work, copy `/usr/local/apache2/conf/httpd.conf` from the image, remove the `#` before `Include conf/extra/httpd-mpm.conf`, and mount the copy in its place. `WORKER_CONNECTIONS=25` then keeps Apache at one process of 25 threads.

The two images take the same configuration and give the same answers. With 4 CPUs and 10 KB forms:

| Clients | Alpine | Debian |
| ---: | ---: | ---: |
| 1 | 14 / 14/s | 18 / 19/s |
| 4 | 29 / 29/s | 73 / 69/s |
| 128 | 13 / 18/s | 69 / 72/s |

The threads of a process get in each other's way in the Alpine image. Under load, they waited for a lock 731,000 times in 5 seconds, against 773 with Debian. With one thread per process (the `prefork` module instead of `event`), Alpine went from 13 and 18/s to 42/s with 128 clients. The likely reason is the memory allocator of Alpine (musl), which has one lock per process, but which lock it is was not traced. nginx uses Alpine too and is not affected: its workers have one thread.

## Benchmark

Each WAF is called directly, without Traefik, so these numbers are the ceiling of the WAF and not of the plugin.

- One 20-CPU machine with Docker. The WAF has 4 CPUs of its own unless the table says otherwise, and the load comes from other CPUs.
- CRS 4.25.3 at paranoia level 1, with the files of [the example](../examples/modsecurity/README.md). nginx 1.30.9, Apache 2.4.72 on Debian, Coraza 3.8.2 on Caddy 2.11.9, CrowdSec 1.8.3 with the collections `appsec-virtual-patching` and `appsec-generic-rules`.
- Each client sends one request after another, for 3 to 4 seconds. No request is an attack. The bodies are forms with fields of about 120 characters.
- One value is one run, two are two runs. Differences under about 15% mean nothing.

### Requests at once

Requests answered per second, with 4 CPUs. AppSec has `routines: 4`.

| | GET, 1 client | GET, 128 clients | 10 KB, 1 client | 10 KB, 4 clients | 10 KB, 128 clients |
| --- | ---: | ---: | ---: | ---: | ---: |
| AppSec | 3,750 | 20,868 | 2,495 | 7,837 | 10,155 |
| Coraza | 1,711 | 6,982 / 7,111 | 32 / 31 | 118 / 120 | 110 / 111 |
| nginx | 396 | 1,747 / 1,667 | 23 / 24 | 72 | 93 |
| Apache | 599 | 2,398 / 2,077 | 18 / 19 | 73 / 69 | 69 / 72 |

With 10 KB forms, going from 4 to 128 clients adds waiting and little else. The median answer goes from 33 ms to 0.96 s on Coraza, from 42 ms to 1.3 s on nginx, and from 52 ms to 1.6 s on Apache.

With 128 clients, Apache closed a few connections without an answer: 3 of 355 calls in one run and 6 of 374 in the other. The plugin counts that as a failure of the WAF.

### More CPUs

Requests answered per second, with 4 clients per CPU (8 for AppSec, with `routines` equal to the CPUs).

| | GET: 1 CPU | 2 CPUs | 8 CPUs | 10 KB: 1 CPU | 2 CPUs | 8 CPUs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| AppSec | 6,030 | 11,644 | 33,265 | 2,828 | 5,149 | 16,207 |
| Coraza | 1,782 | 3,585 | 12,976 | 30 | 57 | 222 |
| nginx | 457 | 902 | 3,752 | 22 | 46 | 141 |
| Apache | 680 | 1,353 | 1,665 | 19 | 36 | 114 |

All grow with the CPUs, so either more CPUs or more replicas of the WAF work. Apache is the exception for small GET requests, which hardly grew from 2 to 8 CPUs. The cause is not known.

### Small requests next to large ones

Four clients send small GET requests while eight others send bodies of 100 KB. Median and p99 of the small ones:

| | Alone | Next to the large ones |
| --- | ---: | ---: |
| AppSec, `routines: 1` | 0.6 / 1.9 ms | 5.2 / 8.6 ms |
| AppSec, `routines: 4` | 0.5 / 1.2 ms | 2.2 / 9.4 ms |
| Coraza | 0.9 / 1.5 ms | 16 / 72 ms |
| nginx | 4.2 / 8.0 ms | **1,960 / 1,996 ms** |
| Apache | 1.8 / 4.3 ms | 2.7 / 14 ms |

If your site mixes uploads or large forms with small requests, this matters more than the throughput. To avoid it, skip those routes with [`bypassModsec`](configuration.md#bounceractionrules) if CRS adds nothing there, or do not use nginx.

### Large bodies

128 clients with bodies of 100 KB:

| | Answers | Median time | Most memory |
| --- | ---: | ---: | ---: |
| AppSec, `routines: 4` | 2,729/s | 46 ms | 146 MB |
| Coraza | 12/s | 10.5 s | 2,043 MB |
| nginx | 10/s | 12.7 s | 174 MB |
| Apache | 7/s | 16.2 s | 2,311 MB |

The three CRS medians are over the default `modsecHttpTimeout` of 10 s: through the plugin, most of these would count as failures. See [what happens then](failure-modes.md).

### Not measured

Paranoia levels above 1, CRS exclusions, JSON or multipart bodies under load, Apache with fewer threads or processes, and the recommended number of connections through the plugin: it comes from the tables above. Measure with your own traffic before a busy deployment.
