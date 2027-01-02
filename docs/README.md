[README](../README.md) › Documentation

# Documentation

Pick the page for what you want to do.

## Get started

| Page | What it covers |
| ---- | -------------- |
| [Introduction](introduction.md) | What the plugin does, what it looks like, and what CrowdSec is |
| [Quick start](quick-start.md) | Run a demo on your machine, or add the plugin to your Traefik |
| [Differences from the original plugin](differences.md) | What this rewrite changes and adds |

## Understand

How the whole thing works. Read them in this order.

| Page | What it covers |
| ---- | -------------- |
| [Architecture](architecture.md) | The big picture: what CrowdSec is, every piece around the plugin, how they connect, and the logs CrowdSec reads |
| [How a request is checked](how-it-works.md) | The order of the checks, the legs (LAPI, rate limit, AppSec, ModSec, captcha), what the visitor gets, the request body |
| [Share connections between routers](middleware-architecture.md) | One middleware or several: what the middleware that connects holds, what stays per router, several engines, AppSec only, reloads |
| [When a dependency is down](failure-modes.md) | What each leg does when LAPI, AppSec, the ModSecurity sidecar, Redis or the captcha provider fails, and the settings that decide it |

## Checks

Everything about one check, on one page. They are in the order they run; the captcha is last because it is an answer the others can give.

| Page | What it covers |
| ---- | -------------- |
| [Your own rules](rules.md) | Ban, ask for a captcha or skip a check by country, path, host, method, header or cookie, without CrowdSec |
| [CrowdSec decisions](decisions.md) | Decisions and their scopes, how they reach the plugin (`stream`, `live`, `none` and `alone`), and the cache |
| [Rate limit](rate-limit.md) | Sliding window and token bucket with animated diagrams, how to choose, buckets, several replicas, Redis outages, recommendations |
| [AppSec](appsec.md) | The WAF of CrowdSec: what happens to a request, bot detection, captcha from a rule |
| [ModSecurity (OWASP CRS)](modsecurity.md) | The CRS sidecar, with ModSecurity or Coraza: how the leg works, speed, setup, tuning, reading why a request was blocked |
| [Captcha](captcha.md) | What can ask for one, how it works, providers, the captcha page |
| [reCAPTCHA Enterprise](recaptcha-enterprise.md) | Checkbox and score keys from Google Cloud: setup, how an answer is checked, failure codes |

## Set up

| Page | What it covers |
| ---- | -------------- |
| [Set up the full stack](setup.md) | Every piece in order, with a check after each step: decisions, access log, AppSec, CRS sidecar, rate limit, captcha |
| [Connect to CrowdSec](connect-to-crowdsec.md) | LAPI and AppSec keys, client certificates, HTTPS to LAPI and AppSec |
| [Configuration reference](configuration.md) | Static and dynamic Traefik configuration, and every setting grouped by area |
| [How-to guides](how-to/README.md) | Common tasks: test a ban, read the verdict in logs, run behind a proxy, keep captchas off APIs… |

## Scalability and performance

| Page | What it covers |
| ---- | -------------- |
| [Yaegi vs compiled](yaegi-vs-compiled.md) | CPU, memory and response time of the plugin interpreted by Yaegi and compiled into Traefik |
| [What each check costs](cost-per-check.md) | CPU, memory and response time of the rate limit, AppSec and ModSecurity |
| [Compare the WAFs under load](waf-comparison.md) | AppSec, nginx, Apache and Coraza: which one to choose for your traffic, why their numbers differ, and the settings and size for each |
| [Plan for load](scalability.md) | What to decide before a busy deployment: how to run the plugin, which checks to turn on, connections, replicas |
| [Connections and load](connections.md) | How many connections the plugin opens to AppSec, LAPI, ModSecurity and Redis, how that behaves under load, and how to size it |

## Examples

Each example is a runnable Docker Compose setup, except Kubernetes and the binary VM.

| Example | Shows |
| ------- | ----- |
| [behind-proxy](../examples/behind-proxy/README.md) | Behind another proxy service (ex: Cloudflare) |
| [redis-cache](../examples/redis-cache/README.md) | Redis as an external shared cache |
| [trusted-ips](../examples/trusted-ips/README.md) | Trusted IPs (ex: LAN or VPN) that CrowdSec does not filter |
| [binary-vm](../examples/binary-vm/README.md) | CrowdSec and Traefik installed as binaries in a single VM |
| [tls-auth](../examples/tls-auth/README.md) | HTTPS and TLS authentication with CrowdSec |
| [kubernetes](../examples/kubernetes/README.md) | CrowdSec and Traefik in Kubernetes |
| [standalone-mode](../examples/standalone-mode/README.md) | Traefik in standalone mode, without CrowdSec |
| [appsec-enabled](../examples/appsec-enabled/README.md) | AppSec enabled |
| [captcha](../examples/captcha/README.md) | Captcha remediation |
| [custom-ban-page](../examples/custom-ban-page/README.md) | A custom ban HTML page |
| [custom-captcha](../examples/custom-captcha/README.md) | A custom Wicketkeeper captcha |
| [geoenrich-decisions](../examples/geoenrich-decisions/README.md) | A geoenrich plugin for CrowdSec country decisions |
| [modsecurity](../examples/modsecurity/README.md) | An OWASP CRS sidecar (ModSecurity or Coraza) next to LAPI and AppSec |

## Contribute

| Page | What it covers |
| ---- | -------------- |
| [Development](development.md) | Tests, local plugin mode, design notes |
