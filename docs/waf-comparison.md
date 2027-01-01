[Documentation](README.md) › Compare the WAFs under load

# Compare the WAFs under load

The plugin can send requests to CrowdSec AppSec, and to an [OWASP CRS sidecar](modsecurity.md) that runs on nginx, Apache or Coraza. This page explains why they behave so differently under load, helps to choose one, and gives a starting size for each.

- [Which one to choose](#which-one-to-choose)
- [Why the numbers differ](#why-the-numbers-differ)
- [Settings and starting values](#settings-and-starting-values)
- [Measurements](#measurements)

## Which one to choose

**First, AppSec or CRS?** They do different work, so their speeds cannot be compared. AppSec looks for known attacks with a short list of rules. CRS checks every field against hundreds of generic rules, and costs far more CPU. In the test, `../../../../etc/passwd` in a form field was blocked by the three CRS sidecars and allowed by AppSec with its virtual patching and generic rules. The plugin can use both.

**Then, which CRS sidecar?** The three run exactly the same rule files. No one is the fastest at everything: it depends on what your visitors send.

| Most of your traffic is | Take | Why |
| --- | --- | --- |
| Pages, small forms, file uploads | **Coraza** | About 3 to 4 times the `GET` requests of the others, and the most small forms and uploads |
| Long texts: articles, HTML from an editor, long JSON values | **nginx**, or Apache on Debian | About 10 times the requests of Coraza with 100 KB in a few fields |
| Forms or JSON with hundreds of fields | Any of them, with enough CPUs | Slow in all three: 0.3 to 0.5 s of CPU for 100 KB |
| Rules already written for ModSecurity v2 | **Apache**, the Debian image | The other two do not support every v2 directive |

If memory is short, nginx uses the least. If you are not sure what your visitors send, test with your own traffic.

## Why the numbers differ

Three separate things decide how a WAF behaves. A single "requests per second" mixes them.

### 1. What one inspection costs

CPU time to inspect one request, with nothing else running:

| Body | nginx | Apache, Debian | Coraza |
| --- | ---: | ---: | ---: |
| 10 KB form, 3 fields | **8 ms** | **8 ms** | 33 ms |
| 10 KB form, 80 fields | 43 ms | 55 ms | 40 ms |
| 100 KB form, 3 fields | 47 ms | **27 ms** | 322 ms |
| 100 KB form, 800 fields | 376 ms | 515 ms | 322 ms |
| 100 KB file upload | 8 ms | 5 ms | **2 ms** |

- **In nginx and Apache, the number of fields weighs most.** The same 100 KB costs 8 times more in nginx, and 19 times more in Apache, when it is split into 800 fields instead of 3.
- **In Coraza, only the total size of the text matters.** 3 or 800 fields cost the same.
- **An uploaded file is cheap in all three.** Its size says little about its cost.
- **JSON costs the same as a form** with the same fields.

The likely reason is the regular expression engine. ModSecurity, in nginx and Apache, compiles the expressions to machine code (PCRE with JIT), so reading a long text is fast and the work repeated for each field dominates. Coraza uses the engine of Go, which does not, so the time goes into reading the text.

### 2. How many it inspects at once

| | Inspections at once, by default | Where the rest wait |
| --- | --- | --- |
| **AppSec** | **1** in the whole process | In CrowdSec |
| **nginx** | **1 per worker process**, with one worker per CPU | In the worker that has their connection |
| **Apache** | Up to 400: 16 processes of 25 threads | In Apache, for a free thread |
| **Coraza** | No limit | Nowhere: all start, and share the CPUs |

**More inspections at once than CPUs do not give more answers.** Coraza answers 12 requests of 100 KB per second with 4 clients, with 16 and with 128. What changes is the wait, and the memory.

**This explains much of the difference in memory.** With 128 clients and 4 CPUs, Coraza works on 128 bodies at the same time and nginx on 4, while the other 124 wait. Peak memory with forms of 100 KB and 800 fields:

| Clients at once | nginx, 4 workers | nginx, 128 workers | Coraza | Apache, Debian |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 36 MB | 104 MB | 76 MB | 58 MB |
| 4 | 44 MB | 117 MB | 118 MB | 106 MB |
| 16 | 55 MB | 144 MB | 260 MB | 270 MB |
| 128 | **107 MB** | **362 MB** | **887 MB** | **741 MB** |

nginx with 128 workers can also inspect many bodies at once, and its memory more than triples. The rest of the difference is real: Coraza and Apache need more memory for each inspection. The 128 workers are there to compare, not as a recommendation: they answer no more requests.

### 3. What a slow request does to the others

- **nginx stops.** A worker does nothing else during an inspection, so a small request that lands on a busy worker waits for all of it, about 0.4 s for the slowest body above. One on a free worker does not notice. The result depends on which worker got each connection.
- **Coraza and Apache share.** Small requests go on next to the large ones, somewhat slower.
- **AppSec** works like nginx with a single worker, until [`routines`](#crowdsec-appsec) is raised. Its inspections are short, so the wait is too.

[Small requests next to large ones](#small-requests-next-to-large-ones) has the numbers.

### When the client leaves

**None of the four stops.** When 200 calls were cut before their answer, each WAF spent 89 to 105% of the CPU that inspecting all of them takes. The same happens when a call reaches [`modsecHttpTimeout`](configuration.md#modsechttptimeout) or [`appsecHttpTimeout`](configuration.md#appsechttptimeout): the plugin stops waiting, and the WAF goes on. In overload, a WAF can therefore be working on more requests than the plugin has connections, and use more memory than in the table.

### In their source code

- **AppSec** puts each request in a channel that `routines` runners read, and does not check whether the caller is still there ([`config.go`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.3/pkg/acquisition/modules/appsec/config.go), [`appsec_runner.go`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.3/pkg/acquisition/modules/appsec/appsec_runner.go)).
- **Coraza** inspects in the goroutine of each request, with no limit and no check of the request context ([`coraza.go`](https://github.com/corazawaf/coraza-caddy/blob/v2.7.1/coraza.go)).
- **nginx** runs the inspection inside the event loop of the worker, without threads ([`ngx_http_modsecurity_access.c`](https://github.com/owasp-modsecurity/ModSecurity-nginx/blob/master/src/ngx_http_modsecurity_access.c)).
- **Apache** inspects in the thread of each request, and ModSecurity does not check whether the connection was closed ([`mod_security2.c`](https://github.com/owasp-modsecurity/ModSecurity/blob/v2/master/apache2/mod_security2.c)).

## Settings and starting values

No setting makes an inspection cheaper. They decide how many run at once, where the rest wait, and how much memory that takes.

### What each setting changes

| Setting | If you raise it | If you lower it | Start with |
| --- | --- | --- | --- |
| **Plugin:** `modsecMaxConnections`, `appsecMaxConnections` | More requests at the WAF at once: more memory, and no more answers once its CPUs are busy | The rest wait in Traefik. Too low leaves the WAF idle | The default for small requests, 4 × CPUs of the WAF for large bodies |
| **Plugin:** `modsecHttpTimeout`, `appsecHttpTimeout` | Slow inspections get their verdict, and visitors wait longer | More requests end in the failure action, and the WAF still finishes them | Well over the time of your slowest body |
| **AppSec:** `routines` | More inspections at once, up to the number of CPUs. Above that, nothing more | One slow request delays all the others | The number of CPUs |
| **Coraza:** `GOMEMLIMIT` | More memory before Go cleans up harder | Less memory, but too low spends the CPU on cleaning up | 80% of the memory of the container |
| **nginx:** `NGINX_WORKER_PROCESSES` | More inspections at once and more memory | A slow body blocks a larger share of the requests | The CPUs the container may use |
| **nginx:** `reuseport` | On: more answers when all requests are alike, and longer waits when large and small ones mix | Off: some workers stay idle | Off |
| **Apache:** `MaxRequestWorkers`, `ThreadsPerChild` | More inspections at once and more memory | Requests wait for a free thread | The defaults, and limit it with `modsecMaxConnections` |

Expected from how the software works, but not measured: the timeouts, fewer nginx workers than CPUs, and the thread settings of Apache.

### Connections from the plugin

[`modsecMaxConnections`](configuration.md#modsecmaxconnections) and [`appsecMaxConnections`](configuration.md#appsecmaxconnections) (`128` by default) are the most requests one Traefik replica sends at once. For Coraza, which has no limit of its own, this is the only one.

- **Small requests:** the default is fine.
- **CRS and slow bodies:** start with **4 × the CPUs of the WAF, divided by the Traefik replicas**. In the memory table, Coraza with 4 CPUs answers the same with 16 clients as with 128, with 260 MB instead of 887 MB.
- **Check it against the timeout.** If the WAF is full, the last call waits about this long, which has to be well under `modsecHttpTimeout`:

```text
wait = connections × CPU time of one inspection / CPUs of the WAF
```

For example, with inspections of 0.32 s and 4 CPUs, 128 connections wait 10 s, the default timeout, and 16 connections wait 1.3 s. The rest wait in Traefik, and that wait counts towards the timeout too, so a WAF that is too small still fails. See [Connections and load](connections.md).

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

Requests per second with 4 CPUs and 128 clients. It stops growing at the number of CPUs:

| `routines` | GET | 10 KB form, 80 fields |
| ---: | ---: | ---: |
| 1 (default) | 9,273 | 5,092 |
| 2 | 15,966 | 8,197 |
| **4** | **20,868** | **10,155** |
| 8 | 20,406 | 8,739 |

### Coraza

| Setting | Where | Default | What it does |
| --- | --- | --- | --- |
| **`modsecMaxConnections`** | The plugin | `128` | The only limit on inspections at once. **The first one to lower if memory is a problem** |
| `GOMEMLIMIT` | Environment | No limit | Memory that Go tries not to exceed. A safety net: about 80% of the memory of the container |
| `GOMAXPROCS` | Environment | The CPU limit of the container | CPUs that Go uses. Leave it alone |

**A `GOMEMLIMIT` that is too low costs throughput.** With 128 clients and `GOMEMLIMIT=512MiB`, the peak went from 887 to 563 MB, but the answers from 12 to 5 per second. Fewer connections save more memory and cost nothing.

Give the container a memory limit too. Under overload with clients that leave, Coraza has gone over 5 GB.

### nginx

| Setting | Where | Default | What it does |
| --- | --- | --- | --- |
| **`NGINX_WORKER_PROCESSES`** | Environment | `auto` | Inspections at once. `auto` counts the CPUs of the **host**, not the CPU limit of the container |
| `WORKER_CONNECTIONS` | Environment | `1024` | Open connections per worker. Not a limit on inspections |
| `reuseport` | `listen` in [inspect-only.conf](../examples/modsecurity/crs-nginx/inspect-only.conf) | Off | Spreads new connections over the workers |

**With a CPU limit** (Kubernetes `limits.cpu`, `docker run --cpus`), set `NGINX_WORKER_PROCESSES` to that number. With a limit of 2 CPUs on a host with 20, and 64 clients, that halved the memory (50 instead of 101 MB) and lowered the p99 from 4.4 to 2.7 s, with the same throughput.

**`reuseport` is a trade.** Without it, a few workers take most connections and others may have nothing to do. With it:

- **When all requests are alike, it answers more:** 94 requests per second instead of 71, on average over six runs with forms of 10 KB and 80 fields, and 8 or 16 clients.
- **When large and small ones mix, the small ones wait more.** The large ones reach every worker, so there is no free one left. Next to 8 large requests, the p99 of the small ones was 1.1 to 2.1 s, instead of 13 to 383 ms.

### Apache

**Use the Debian image** (`4.25.3-apache-202612220412-lts`), not `apache-alpine`. They take the same configuration and give the same answers, but the Alpine one is slower with many requests at once, above all with many fields. Requests per second with 32 clients, two runs:

| | Alpine | Debian |
| --- | ---: | ---: |
| 1 KB form, 8 fields | 86 / 142 | 516 / 531 |
| 10 KB form, 80 fields | 14 / 12 | 64 / 70 |
| 100 KB form, 8 fields | 79 / 87 | 117 / 114 |

The threads of a process get in each other's way in the Alpine image: under load, they waited for a lock 731,000 times in 5 seconds, against 773 with Debian. The likely reason is the memory allocator of Alpine (musl), but which lock it is was not traced. nginx uses Alpine too and is not affected: its workers have one thread.

| Setting | Where | Default | What it does |
| --- | --- | --- | --- |
| **`modsecMaxConnections`** | The plugin | `128` | The simplest way to limit the inspections at once |
| `ThreadsPerChild`, `ServerLimit`, `MaxRequestWorkers` | `conf/extra/httpd-mpm.conf` in the image | `25`, `16`, `400` | Threads per process, processes, and inspections at once. Read only if `httpd.conf` includes the file, and **the image comments that line out** |
| `WORKER_CONNECTIONS` | Environment | `400` | Meant to set `MaxRequestWorkers`, but it **has no effect** for the reason above |

To make those settings work, copy `/usr/local/apache2/conf/httpd.conf` from the image, remove the `#` before `Include conf/extra/httpd-mpm.conf`, and mount the copy in its place.

## Measurements

### How they were taken

- **The WAF alone.** The requests go straight to it, without Traefik. The numbers are the ceiling of the WAF, not what a site gets.
- **One 20-CPU machine with Docker.** The WAF has 4 CPUs of its own, and the load comes from other CPUs.
- **The same rules.** CRS 4.25.3 at paranoia level 1, with identical rule files in the three images, and the setup of [the example](../examples/modsecurity/README.md). nginx 1.30.9, Apache 2.4.72, Coraza 3.8.2 on Caddy 2.11.9, CrowdSec 1.8.3 with `appsec-virtual-patching` and `appsec-generic-rules`.
- **Harmless requests**, which go through all the rules. Each client sends the next one when it gets the answer, for 3 to 8 seconds.
- **Memory** is what the processes use, without the file cache, sampled four times per second. The rows of a column ran one after another in the same container, so a row can include memory kept from the one before.
- **Short runs on one machine.** Read them as orders of magnitude: a difference under about 15% means nothing.

### Throughput by type of request

Requests per second with 32 clients, average of two runs. In bold, the best of the three:

| | nginx | Apache, Debian | Coraza |
| --- | ---: | ---: | ---: |
| GET, no body | 1,840 | 2,170 | **7,100** |
| 1 KB form, 8 fields | 700 | 520 | **980** |
| 10 KB form, 8 fields | **520** | 350 | 120 |
| 10 KB form, 80 fields | 83 | 67 | **113** |
| 100 KB form, 8 fields | **130** | 115 | 12 |
| 100 KB form, 800 fields | 10 | 5 | **12** |
| 100 KB file upload | 770 | 1,310 | **3,060** |

AppSec, with `routines: 4` and its own, much shorter list of rules, answers 22,000 `GET` requests, 10,000 forms of 10 KB and 80 fields, and 1,200 to 3,700 bodies of 100 KB. That is the cost of a different job, not a faster way to do the same one.

### Small requests next to large ones

Eight clients send small `GET` requests, with a pause of 10 ms between them, while others send forms of 100 KB and 800 fields. Response time of the small ones, lowest and highest of three runs:

| Large requests at once | | nginx | nginx, `reuseport` | Apache, Debian | Coraza |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | Median | 5–13 ms | 3–4 ms | 2 ms | 1 ms |
| | p99 | 9–22 ms | 13–392 ms | 8–9 ms | 3 ms |
| 4 | Median | 8–14 ms | 4–7 ms | 3–5 ms | 10 ms |
| | p99 | 14–397 ms | 728–783 ms | 19–27 ms | 30–37 ms |
| 8 | Median | 8–14 ms | 4–737 ms | 5–10 ms | 12–14 ms |
| | p99 | 13–383 ms | 1.1–2.1 s | 34–120 ms | 62–75 ms |

The wide ranges of nginx are chance: they depend on whether a small request shares its worker with a large one. In a separate run, with 4 small clients without pauses next to 8 large ones, the median was 2 s.

If your site mixes slow bodies with small requests, skip those routes with [`bypassModsec`](configuration.md#bounceractionrules) if CRS adds nothing there, or take Coraza or Apache.

### More CPUs

Requests per second, one run, with 4 clients per CPU:

| | GET: 1 CPU | 2 CPUs | 8 CPUs | 10 KB, 80 fields: 1 CPU | 2 CPUs | 8 CPUs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Coraza | 1,782 | 3,585 | 12,976 | 30 | 57 | 222 |
| nginx | 457 | 902 | 3,752 | 22 | 46 | 141 |
| Apache, Debian | 680 | 1,353 | 1,665 | 19 | 36 | 114 |

They grow with the CPUs, so both more CPUs and more replicas of the WAF work. Apache is the exception for `GET`, which hardly grew from 2 to 8 CPUs. The cause is not known.

### Not measured

Paranoia levels above 1, CRS exclusions, and the recommended number of connections through the plugin, which comes from the tables above. Measure with your own traffic before a busy deployment.
