# Real-stack e2e

## Language

**Real-stack e2e**:
The Pester suite that boots Docker Traefik and a live Crowdsec, loads this plugin as a local Traefik plugin, and asserts remediations against that LAPI.
_Avoid_: mock e2e, binary e2e, `tests/e2e/scenarios`

**Mock e2e**:
The bash suite under `tests/e2e/mock/` that runs Traefik as a binary and replaces Crowdsec with `mocklapi`.
_Avoid_: real-stack, Docker e2e

## Overview

Use this suite when the check must include Traefik’s plugin loader and a real Crowdsec (cscli decisions, stream/live, AppSec CRS) or the inspect-only Apache CRS sidecar (ModSec leg). Keep mock e2e for fast plugin-only CI.

## How to use

- Run `./tests/e2e/real/Test-Integration.ps1` or `make e2e_pester` from the repo root.
- On Windows, when `docker info` OSType is not `linux`, the runner selects context `Desktop-Linux` and re-checks. It does not fail closed if the switch fails.
- Bounce routes share one `whoami` (`whoami-test`). Add a router + middleware on that service and set `traefik.http.routers.<name>.service=whoami`. Do not add another whoami container.
- Keep new cases as `tests/e2e/real/*.Tests.ps1`. Put compose and fixtures in `tests/e2e/real/config/`. Do not put cases in `tests/e2e/mock/` or at `tests/` root.
- Identify the client only with `X-Forwarded-For`. Do not parse `RemoteAddr`.
- Custom-ban and captcha compose labels set `bouncerBanFilePath` / `captchaFilePath`. Captcha-serving routes also set `captchaEnabled: true` (empty name fills). Do not use `banHtmlFilePath` / `captchaHtmlFilePath` or leftover `bouncerCaptcha*`.
- Nested plugin maps (`bouncerDecisionScopeHeaders`, geoblock `databaseSources`) MUST use the file provider (`tests/e2e/real/config/dynamic/dynamic-scopes.yml`). Docker labels do not decode those maps.
- Instance-severance reload cases overwrite `tests/e2e/real/config/dynamic/instance-severance.yml` in the watched directory. Keep a real idle router on disk (`sev-idle`). Empty `http: {}` is ignored and leaves the previous routers. After a host write, `docker exec traefik-test touch` the same path so Traefik’s inotify fires on Windows bind mounts, then wait for the exact `sev-*@file` set. Compose mounts `./dynamic` read-write with `--providers.file.watch=true`. Probe the route; do not sleep-only.
- Traefik e2e logs are `--log.format=json` and `--log.nocolor=true`. Plugin labels and file-provider YAML set `logFormat: json`. Do not assert text stems such as `leg=appsec`.
- Real-stack compose and file-provider YAML set `reclaimGraceSeconds: 2` so reclaim dispose is not the production 30s. Instance-severance R2/R5 wait 3s, not 40.
- Every LAPI-owning compose label and mock YAML must set `lapiEnabled: true`. AppSec-only is `false` plus `appsecEnabled: true` (`/waf-only`, mock `appsec`).
- Country matching uses traefik-geoblock enrich on a **public** `X-Forwarded-For`. Do not inject a client-set country header for that case.
- CI runs this suite as four jobs, `e2e (docker + pester / lapi)`, `e2e (docker + pester / appsec)`, `e2e (docker + pester / lifecycle)`, and `e2e (docker + pester / modsec)`, from `tests/e2e/real/PesterDomains.ps1`. Each job boots its own stack. `make e2e_pester` still runs every file. `e2e (binary + mock LAPI)` stays the mock job; `e2e (go + dragonfly)` is DecisionStore `go test` against Dragonfly (`build_e2e_go-redis.md`).
- Domain `modsec` runs the WAF legs: `modsec.Tests.ps1`, `waf_dual.Tests.ps1`, `waf_backoff.Tests.ps1`, and `appsec_full_duplex.Tests.ps1`. They need compose services `waf` (`waf-modsec-test`, inspect-only Apache CRS, `owasp/modsecurity-crs:4.3.0-apache-alpine-202406090906`, drain vhost), `waf-flaky` (`waf-flaky-test`, a second CRS sidecar with the same image and overlay), `waf-5xx` (nginx that returns 503), `appsec-flaky` (`appsec-flaky-test`, nginx `config/appsec-flaky.conf` that proxies to `crowdsec:7422`), `echo-ws` (echoes the request, body included), and `stream-echo` (`stream-echo-test`, `python:3.12-alpine` running `config/stream-echo.py`, no Traefik labels). Client identity stays `X-Forwarded-For`.
- `modsec.Tests.ps1` (`config/dynamic/modsec.yml`) is ModSec alone: allow, a CRS block proven by the rule id in the sidecar log (`docker logs waf-modsec-test`), a GET body blocked by CRS rule 920170, an OPTIONS clean body that passes, an XSS in a POST body, the body replayed to origin, 413 over `modsecBodyLimit` without a sidecar call, the three `bouncerModsecFailureAction` values against `127.0.0.1:9`, WebSocket, `bypassModsec`, and HTTP/2 bodies without `Content-Length` (an empty POST passes, an XSS body reaches CRS, a stalled body on `/modsec-stall` with `modsecBodyReadTimeout: 2s` gets 400 `a=error,r=body-read-timeout` before it ends). Routes: `/modsec-allow`, `/modsec-crs`, `/modsec-body`, `/modsec-fail-pass`, `/modsec-fail-ban`, `/modsec-fail-captcha`, `/modsec-ws`, `/modsec-skip/*`, `/modsec-stall`.
- `waf_dual.Tests.ps1` (`config/dynamic/waf-dual.yml`, router `/dual` on `echo-ws`) runs AppSec and ModSec on one router. AppSec is listener 7424 (`config/acquis.d/appsec-dual.yaml`, appsec config `e2e/dual-vpatch` in `config/appsec-configs/e2e-dual-vpatch.yaml`): no CRS, `DropRequest` when the path contains `appsec-drop`. So `a=ban,r=appsec` and `a=ban,r=modsec` tell the legs apart. It covers order, an AppSec block that never reaches the sidecar (a unique marker missing from the sidecar log), `bypassAppsec` and `bypassModsec` per leg, and one body shared by both legs and replayed to origin.
- `waf_backoff.Tests.ps1` (`config/dynamic/waf-backoff.yml`) covers the admission gate of both legs. `/waf-backoff-default` is AppSec with no `appsecUnhealthy*` key, no failure action, and no backoff action, pointed at `waf-5xx`: with the packaged defaults (cooldown 10 s, failure and backoff action `passthrough`) every request reaches the origin (200, no verdict header), the listener sees at most 5 calls, and a fresh stack logs one `crowdsec appsec backoff started`. The gate state lives in the Traefik process for 10 s, so a rerun on the same stack may start already tripped; the case asserts never more than 5 listener hits. `/appsec-cycle` (AppSec through `appsec-flaky`, published as instance `appsec-cycle`, plus ModSec on `waf`) and `/modsec-cycle` (ModSec on `waf-flaky`, plus AppSec on 7424) use a 10 s cooldown and the `ban` failure action. Each cycle stops its container (`appsec-flaky-test` or `waf-flaky-test`), sees 5 `a=ban,r=<leg>-failure`, then a skip answered with the default backoff action `passthrough` while the other leg still blocks, then starts the container and waits for the probe to reopen the leg. In the AppSec cycle, `/appsec-backoff-ban` subscribes to instance `appsec-cycle` with `bouncerAppsecBackOffAction: ban`: during the same skip it answers `a=ban,r=appsec-backoff`, which proves the shared gate and the per-router action. It asserts exactly one `backoff started` and one `backoff ended` line per outage. `AfterAll` always starts the container again.
- `appsec_full_duplex.Tests.ps1` (`config/dynamic/appsec-full-duplex.yml`, router `/appsec-full-duplex` on the file-provider service `stream-echo`) is AppSec alone on listener 7424 with `appsecBodyLimit: "1048576"` and `lapiEnabled: "false"`. `stream-echo` sends its response header at once and echoes each request chunk as it reads it, so it answers while it still reads the body. The case POSTs 1 MiB + 100 KiB of random bytes over HTTP/1.1, once with `Content-Length` and once chunked, and checks the echo is byte-exact (length and SHA-256). `echo-ws` reads the whole body before it answers, and `traefik/whoami` drops part of a chunked body by itself, so neither can stand in for `stream-echo`.
- `lapi_backoff.Tests.ps1` (domain `lapi`, `config/dynamic/lapi-backoff.yml`) covers the LAPI live gate. `/lapi-cycle` is a `live` LAPI connection through `lapi-flaky` (`lapi-flaky-test`, nginx `config/lapi-flaky.conf` that proxies to `crowdsec:8080`) with its own key `BOUNCER_KEY_LAPI_BACKOFF`, `lapiUnhealthyBackOffPeriodSecs: 10`, `lapiHttpTimeout: 2s`, and metrics off. The case stops `lapi-flaky-test`, sees 5 `a=ban,r=lapi-failure`, then a fast `a=ban,r=lapi-backoff` (well under the 2 s timeout), starts the container, waits for a 200, and asserts one `crowdsec lapi backoff started` and one `ended`. Every request uses a fresh `X-Forwarded-For`, because live mode caches a clean answer. `AfterAll` always starts the container again. Never stop `crowdsec` for this: every suite uses it.
- Routes that run against a permanently down backend pin the gate off so each request shows the failure action: AppSec compose labels and mock AppSec YAML pin `appsecUnhealthyBackOffPeriodSecs: 0`, `/lapi-fail-ban` and `/lapi-fail-pass` pin `lapiUnhealthyBackOffPeriodSecs=0` (otherwise the readiness probe on `/lapi-fail-pass` would see `a=ban,r=lapi-backoff`), and the three `/modsec-fail-*` middlewares pin `modsecUnhealthyBackOffPeriodSecs: "0"`. The packaged cooldown of every gate is 10 s.

## Pattern snippet

```powershell
./tests/e2e/real/Test-Integration.ps1
# one file
./tests/e2e/real/Test-Integration.ps1 -TestPath "./tests/e2e/real/mode_live.Tests.ps1"
```

## Key files

- `tests/e2e/real/Test-Integration.ps1`
- `tests/e2e/real/PesterDomains.ps1`
- `tests/e2e/real/config/docker-compose.test.yml`
- `tests/e2e/real/config/dynamic/dynamic-scopes.yml`
- `tests/e2e/real/config/dynamic/modsec.yml`
- `tests/e2e/real/config/dynamic/waf-dual.yml`
- `tests/e2e/real/config/dynamic/waf-backoff.yml`
- `tests/e2e/real/config/dynamic/appsec-full-duplex.yml`
- `tests/e2e/real/config/stream-echo.py`
- `tests/e2e/real/config/dynamic/lapi-backoff.yml`
- `tests/e2e/real/instance_severance.Tests.ps1`
- `tests/e2e/real/modsec.Tests.ps1`
- `tests/e2e/real/waf_dual.Tests.ps1`
- `tests/e2e/real/waf_backoff.Tests.ps1`
- `tests/e2e/real/appsec_full_duplex.Tests.ps1`
- `tests/e2e/real/lapi_backoff.Tests.ps1`
- `tests/e2e/real/rate_limit.Tests.ps1`
- `tests/e2e/real/config/dynamic/rate-limit.yml`
- `tests/e2e/real/rate_limit_shared.Tests.ps1`
- `tests/e2e/real/config/dynamic/rate-limit-shared.yml`
- `tests/e2e/real/rate_limit_captcha.Tests.ps1`
- `tests/e2e/real/config/dynamic/rate-limit-captcha.yml`
- `tests/e2e/real/*.Tests.ps1`
- `.github/workflows/e2e.yml`

## Gotchas

- Compose bind-mounts the **repository root** into Traefik’s local plugin path (`../../../..` from `tests/e2e/real/config`).
- Send an HTTP/2 body without `Content-Length` with `Invoke-H2cUnknownLengthRequest` (`tests/e2e/real/TestUtils.ps1`): h2c prior knowledge through .NET `HttpClient` with a pipe body, optional `-StallSeconds`, and `ElapsedMs` until Traefik answered. The curl shipped on Windows has no HTTP/2.
- Windows Docker Desktop in Windows-container mode: the runner runs `docker context use Desktop-Linux`. A machine without that context still fails at compose.
- Redis-cache cases need Dragonfly (`docker.dragonflydb.io/dragonflydb/dragonfly:v1.40.2`) on the compose network as `dragonfly:6379`.
- Do not put a second Redis route under `PathPrefix(`/redis-cache`)` (for example `/redis-cache-hold`). Traefik can apply the short-TTL middleware to that path; the restart proof uses `/hold-redis`.
- Redis cache keys are the client IP. A long-TTL restart case MUST use a different `X-Forwarded-For` than a short-TTL case, or a cache hit will keep the 2s key and never `SET EX 120`.
- AppSec cases need Crowdsec `appsec-crs-inband` and `acquis.yaml` on 7422; first boot downloads CRS. ModSec CRS is a separate inspect-only sidecar (`waf`), not Crowdsec AppSec. Listener 7424 runs no CRS on purpose, so a CRS payload on `/dual` and `/modsec-cycle` is decided by the sidecar alone.
- The 7422 listener also loads local `e2e/rate-limit` (`config/appsec-configs/e2e-rate-limit.yaml`): `RateLimit()` 2/m per client IP on `/ratelimit`, which needs Crowdsec `v1.8.2`+. The bucket lives in Crowdsec memory and survives between Pester runs on the same container, so the case picks a fresh `X-Forwarded-For` each run.
- The 7422 listener also loads local `e2e/captcha-verdict` (`config/appsec-configs/e2e-captcha-verdict.yaml`): `pre_eval` `SetRemediation("captcha")` plus `DropRequest` (a pre_eval remediation only applies on an in-band interrupt) on `/captcha-appsec/verdict` and `/waf-only/captcha-verdict`, and on GET only for `/captcha-appsec/verdict-get`. Crowdsec answers `{"action":"captcha","http_status":403}` with no body; the alert carries no remediation, so no LAPI decision follows. `captcha.Tests.ps1` "AppSec captcha verdict" solves it on the `captcha-appsec` router with the dummy verifier.
- Usage-metrics cases (`usage_metrics.Tests.ps1`) need `lapiMetricsUpdateIntervalSeconds=10` on `/stream`, `/trusted`, and `/appsec`. Default 600s would miss CI. `/stream` and `/trusted` MUST NOT share a LAPI key: two stream owners with the same host and key both `New`, but CrowdSec has one stream cursor per hashed key and this process logs `crowdsec lapi stream collision`. Each stream middleware POSTs on its own ticker.
- Bot-detection cases need Crowdsec `v1.8.0` or later (the stack runs `v1.8.3`), collection `crowdsecurity/appsec-bot-challenge`, `acquis.d` on 7423, and a Traefik `PathPrefix(/crowdsec-internal/challenge)` through the same AppSec middleware. A stale `crowdsec-config-test` volume from 1.7.8 can hide the new acquisition — recreate the volume after the image bump. The `crowdsec-challenge` router's service is the 7423 listener, which answers a direct request with 401, so a forward is never a 200 there. `bouncer-bot` sets `X-Remediation`: only the plugin relay writes `a=captcha,r=challenge`, which tells a relay from a forward. On 1.8.3 with no cookie AppSec answers every path under the prefix itself (`fpscanner.js`, `pow-worker.js`, `custom.js`, `submit`, and the challenge page for an unknown name). AppSec only allows a prefix path once the visitor holds a valid `__crowdsec_challenge`; Pester mints one through `/origin-scheme` (`GrantChallengeCookie`) instead of running the browser proof of work, and then an unknown prefix path is the plugin's 404. `bouncer-bot` uses `lapiMetricsUpdateIntervalSeconds=10` and its own key (cscli bouncer `BOT`); read it with `Get-CscliBouncerMetricValue -Bouncer "BOT"` from a settled count.
- The test LAPI key `40796d93c2958f9e58345514e67740e5` is a fixture, not a production secret. Pester talks to LAPI with that key. Compose reuses it only on middlewares whose SessionHex already differs (none `/whoami`, stream `/stream`, live `/live`, none `/lapi-fail-ban` on `crowdsec:9`, appsec `/waf-only`). Every other Traefik name that would share mode+host registers its own `BOUNCER_KEY_*`. Isolation is a second bouncer API key, not a second middleware name.
- The file-provider stream bouncer uses `BOUNCER_KEY_TRAEFIK_SCOPES`. Do not share one LAPI stream key with the docker-label `/stream` middleware: polls race the CrowdSec cursor (`crowdsec lapi stream collision`). Isolation is a second bouncer API key.
- Captcha solve uses `captchaProvider: custom` and compose service `dummy-captcha` (`POST /siteverify` always `{"success":true}`). Pester POSTs `dummy-captcha-response` and asserts `crowdsec_captcha_gate`. Do not call hCaptcha/Turnstile.
- Traefik drops unused keys. An old-key-only `banHtmlFilePath` / `captchaHtmlFilePath` label serves CreateConfig defaults, not the suite HTML.
- Extra coverage routes (`/header-none`, `/lapi-fail-*`, `/waf-only`, `/waf-fail-*`, `/status-429`, `/short-captcha`, `/modsec-*`) share the same `whoami` origin. Do not put them under `PathPrefix(/appsec)` or `PathPrefix(/captcha)`.
- Username/AS/Country placeholder cases use `/header-none` (file-provider `bouncerDecisionScopeHeaders`, no geoblock). Do not inject `CF-IPCountry` on `/scope-none` — geoblock overwrites `X-IPCountry`.
- LAPI/AppSec failure-action routes point at `crowdsec:9` with `lapiHttpTimeout=2s` and `appsecHttpTimeout=2s`. Do not `docker pause` Crowdsec; that would stall the shared LAPI. A real outage stops a container only one route uses (`appsec-flaky-test`, `waf-flaky-test`, `lapi-flaky-test`), never `crowdsec` or `waf`.
- Docker labels for `LapiHost` are `lapihost`. `lapishost` (extra `s`) does not match; Traefik drops it and CreateConfig keeps `crowdsec:8080`.
- Rate-limit cases (`rate_limit.Tests.ps1`, `config/dynamic/rate-limit.yml`) count in the stack's Dragonfly, and a counter outlives its run by two windows. Each run picks one random `10.x.y.0/24` and each case its own host in it; never reuse a fixed `X-Forwarded-For`. The bucket list (objects with a nested `key` list) is file provider only. `/rate-limit/` owns a LAPI client with `BOUNCER_KEY_RATE_LIMIT` and `lapiMetricsUpdateIntervalSeconds: 10` for the `plugin:ratelimit:<bucket>` drop; the `-down-` routers point at `dragonfly:1`. `/rate-limit/` and `/rate-limit-token-bucket/` set `rateLimitQuotaHeaders`, the other routers leave it off: assert with `Assert-QuotaHeaders` (Reset within 1s) or `Assert-NoQuotaHeaders`. `/rate-limit-token-bucket/` owns a `rateLimitAlgorithm: tokenBucket` policy (bucket `burst`: 1 per 5s, `burst: 3`, default sync rate, which the token bucket does not read): its case sends the burst, reads `Retry-After` (4 to 5), sleeps it, and expects one admit; tokens refill in seconds, so it needs no window wait. `/rate-limit-bad-row/` sets `algorithm` on a bucket: its middleware fails at startup, Traefik does not serve the router, and the case greps the Traefik log for the error that names `rateLimitAlgorithm`.
- The shared rate-limit leg (`rate_limit_shared.Tests.ps1`, `config/dynamic/rate-limit-shared.yml`): owner `rl-shared-owner` (`bouncerEnabled: false`, `rateLimitStatusCode: 503` so a subscriber answer is visibly the owner's) publishes `rl-shared`; subscribers `rl-shared-a` and `rl-shared-b` log at TRACE for the `crowdsec bouncer bound|unbound` lines. Owner removal and the bucket edit rewrite that file with the instance-severance harness (rm in the container, host write, `docker cp`, `touch`, wait for the `rl-shared-*@file` routers) and `AfterAll` / `AfterEach` write the committed bytes back. "Owner removed" keeps the owner router with a middleware that opens no leg (severance R5 shape): a file-provider replace does not cancel the old constructor context, so deleting the middleware would leave the client published. Its log assertions poll with a deadline: the file write can make Traefik reload more than once, and under Yaegi each rebuilt subscriber logs one owner-unavailable WARN, so the case waits until the WARN counts stop moving (3 equal reads 1s apart) before it checks that requests add none, and polls for the bound and owner-available INFO lines after the owner returns.
- Captcha buckets (`rate_limit_captcha.Tests.ps1`, `config/dynamic/rate-limit-captcha.yml`, static): owner `rl-captcha-owner` publishes `per-ip-soft` (captcha, 2/h) listed before `per-ip-hard` (ratelimit, 5/h). `/rl-captcha/` owns its custom-provider dummy captcha (`dummy-captcha`, `/e2e-captcha.html`, whose form posts the marker) and has no AppSec, so the solve proves the rate-limit step itself answers the challenge form; `/rl-captcha/api/` is its `bypassCaptcha` path. `/rl-captcha-nocaptcha/` has no captcha and logs at TRACE so each `crowdsec bouncer bound` line pairs with one bind ERROR; each bind logs one ERROR, and a dynamic-config reload can build the middleware again and bind again, so assert ERROR count = bound count, not a fixed 1.
- Both files follow the rate-limit client-address rule: one random `10.x.y.0/24` per run, one host per case, readiness probes on hosts 249 and 250. Windows are 1h so a case does not straddle a window edge; counters outlive a run by two windows.
- Compose IPAM is `172.28.0.0/16` (gateway `172.28.0.1`) so docker-label `bouncerForwardedHeadersTrustedIPs` can pin that gateway without colliding with a common `172.20.0.0/16` on the same Docker engine. File-provider routes still trust `172.16.0.0/12`.
