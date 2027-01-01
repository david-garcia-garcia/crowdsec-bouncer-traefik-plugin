## ADDED Requirements

### Requirement: Real stack covers the observe mode
The real-stack Pester suite SHALL run one router with `bouncerObserveOnly` and one router with one observed leg next to enforcing ones, inside Traefik's plugin loader. Each case SHALL use a client address no other case uses.

#### Scenario: Global observe lets a banned client through
- **WHEN** a client with a CrowdSec ban requests the router with `bouncerObserveOnly: true`
- **THEN** the origin answers
- **AND** the verdict header starts with `a=ban,r=lapi`, has `l=block`, and ends with `m=observe`

#### Scenario: Enforcing leg still blocks
- **WHEN** a client with a CrowdSec ban sends a CRS payload to a router that observes only LAPI
- **THEN** the response is HTTP 403 with `a=ban,r=modsec`, `l=block`, and no `m` member

## MODIFIED Requirements

### Requirement: Real stack covers ModSecurity CRS inspect
The Pester suite SHALL include domain `modsec` with `modsec.Tests.ps1`, `modsec_engines.Tests.ps1`, `waf_dual.Tests.ps1`, and `waf_backoff.Tests.ps1`. Compose SHALL start an inspect-only Apache CRS sidecar `waf` (OWASP CRS image, drain/inspect-only, not a reverse-proxy to a second origin) and a second one, `waf-flaky`, that only the ModSec backoff route uses. A Traefik route SHALL send traffic through this plugin with `modsecEnabled` / `modsecUrl` (or bounce `modsecInstanceName`). Client identity SHALL remain `X-Forwarded-For`. The partition in `PesterDomains.ps1` SHALL list every `*.Tests.ps1`, including the ModSec files. Compose SHALL also start an inspect-only nginx CRS sidecar `waf-nginx` (ModSecurity v3) that mounts `examples/modsecurity/crs-nginx/inspect-only.conf`, and `modsec_engines.Tests.ps1` SHALL hold `waf` and `waf-nginx` to the same contract. Bombardier benches MUST NOT be product tests.

#### Scenario: Clean GET is allowed
- **WHEN** the ModSec route receives a benign GET
- **THEN** the backend whoami response is allowed
- **AND** the verdict header is `a=pass` with `ms=ok`

#### Scenario: Each engine inspects an allowed request once
- **WHEN** a request that matches CRS rule 920350 below the threshold goes through the Apache or the nginx sidecar
- **THEN** the request is allowed
- **AND** that sidecar's log names rule 920350 exactly once for that URI

#### Scenario: Conditional and range headers are not a block
- **WHEN** a clean request carries `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`, or `Range`
- **THEN** it reaches whoami with either sidecar

#### Scenario: CrowdSec counts both log formats
- **WHEN** a CRS critical rule matches on the Apache (ModSecurity v2) or the nginx (ModSecurity v3) sidecar
- **THEN** the logged line carries the rule id, the client address, and that engine's severity format
- **AND** `cscli explain --type modsecurity` parses it and feeds scenario `crowdsecurity/modsecurity`
- **AND** the `Access denied` line parses without feeding the scenario

#### Scenario: The nginx sidecar inspects every path and survives a kill
- **WHEN** a traversal is sent to `/healthz` on `waf-nginx`
- **THEN** the sidecar answers 403
- **AND** after `docker kill` and `docker start` it blocks again

#### Scenario: CRS traversal is blocked
- **WHEN** the ModSec route receives `?test=../etc`
- **THEN** the response is the sidecar 403 with `a=ban,r=modsec`
- **AND** whoami is not called
- **AND** the sidecar log names CRS rule 930110 for that URI

#### Scenario: CRS judges a body on GET
- **WHEN** a GET to the ModSec route carries a body
- **THEN** the plugin forwards that body to the sidecar
- **AND** the response is HTTP 403 with `a=ban,r=modsec`
- **AND** the sidecar log names CRS rule 920170 for that URI

#### Scenario: A clean OPTIONS body passes
- **WHEN** an OPTIONS request carries a clean JSON body
- **THEN** the request is allowed

#### Scenario: A body payload reaches CRS and the body reaches origin
- **WHEN** a POST body carries an XSS payload
- **THEN** the response is HTTP 403 with `a=ban,r=modsec` and the sidecar logs a 941xxx rule
- **AND** a clean POST body is echoed by the origin unchanged

#### Scenario: Body over limit is 413
- **WHEN** the ModSec route sets a small `modsecBodyLimit`
- **AND** the client POST exceeds that limit
- **THEN** the response is HTTP 413
- **AND** the sidecar logs no rule for that URI

#### Scenario: Failure actions on a down sidecar
- **WHEN** the sidecar URL is unreachable
- **THEN** `bouncerModsecFailureAction` `passthrough` lets the request reach whoami with `a=pass` and `ms=fail`
- **AND** `ban` serves the custom ban page with HTTP 403, reason `MODSEC`, and `a=ban,r=modsec-failure`
- **AND** `captcha` serves the captcha page with `a=captcha,r=modsec-failure`

#### Scenario: WebSocket through the ModSec leg
- **WHEN** a client opens a WebSocket on a ModSec route backed by an echo server
- **THEN** the handshake is inspected and two text frames are echoed on one connection
- **AND** a handshake carrying a CRS payload is blocked with HTTP 403
- **AND** a lone `Upgrade: websocket` header without a Connection upgrade token is still inspected

#### Scenario: Action-rule skip bypasses CRS
- **WHEN** a matching `bypassModsec` (or `bypass`) rule matches
- **AND** the query string would otherwise trip CRS
- **THEN** the request is allowed
- **AND** the same payload on a path the rule does not match is blocked with `a=ban,r=modsec`

### Requirement: Real stack covers the admission gate of both WAF legs
`waf_backoff.Tests.ps1` SHALL cover the AppSec gate with its shipped defaults against `waf-5xx`, one real outage and recovery per leg, and one router with a non-default backoff action. Each outage SHALL stop and start a container only its own routes use: `appsec-flaky-test` (nginx proxy to `crowdsec:7422`) for AppSec, `waf-flaky-test` for ModSec. `AfterAll` SHALL start that container again. Cycle routes SHALL use a 10 s cooldown and the `ban` failure action, and SHALL run the other WAF leg on the same router. The ModSec failure-action routes on an unreachable sidecar SHALL set `modsecUnhealthyBackOffPeriodSecs: 0`.

#### Scenario: Default AppSec gate
- **WHEN** a route sets no `appsecUnhealthyBackOffPeriodSecs`, no `bouncerAppsecFailureAction`, and no `bouncerAppsecBackOffAction`, and AppSec answers 503
- **THEN** every request reaches the origin with `a=pass`, and `as` is `fail` and then `backoff`
- **AND** at most 5 requests reach the listener
- **AND** a fresh stack logs exactly one `crowdsec appsec backoff started` line for that middleware

#### Scenario: AppSec outage and recovery
- **WHEN** `appsec-flaky-test` is stopped
- **THEN** 5 requests answer HTTP 403 with `a=ban,r=appsec-failure`
- **AND** the next clean request reaches the origin with `a=pass` and `as=backoff`, while a CRS payload is still blocked with `a=ban,r=modsec`
- **AND** after the container starts and the cooldown ends, AppSec answers `a=ban,r=appsec` again
- **AND** Traefik logs exactly one `crowdsec appsec backoff started` and one `crowdsec appsec backoff ended` line for that outage

#### Scenario: Shared gate with a per-router backoff action
- **WHEN** a second router subscribes to the AppSec instance of the AppSec cycle route and sets `bouncerAppsecBackOffAction: ban`
- **AND** the AppSec cycle has tripped the shared gate
- **THEN** a clean request on the second router answers HTTP 403 with `a=ban,r=appsec-backoff` while the cycle route's clean request reaches the origin
- **AND** `appsec-flaky-test` receives no request from either router while the gate backs off

#### Scenario: ModSec outage and recovery
- **WHEN** `waf-flaky-test` is stopped
- **THEN** 5 requests answer HTTP 403 with `a=ban,r=modsec-failure`
- **AND** the next clean request and a CRS payload both reach the origin, while the AppSec drop path is still blocked with `a=ban,r=appsec`
- **AND** after the container starts and the cooldown ends, the sidecar answers `a=ban,r=modsec` again
- **AND** Traefik logs exactly one `crowdsec modsec backoff started` and one `crowdsec modsec backoff ended` line for that outage

### Requirement: Real stack covers the Redis rate limit
The real-stack Pester suite SHALL run the rate-limit leg inside Traefik's plugin loader against the stack's Dragonfly service, configured through the file provider (the bucket list is a list of objects with nested lists, which Docker labels do not decode). It SHALL prove: a `ratelimit` bucket answers `rateLimitStatusCode` with `Retry-After` and remediation header `a=ban,r=ratelimit,b=<bucket>` after `requests` hits; a different client address is not limited by that counter; a `bypassRateLimit` action rule lets the over-limit client through; a router with `bouncerRateLimitObserveOnly` lets the over-limit client through and reports the verdict with `m=observe`; an unreachable Redis with `rateLimitFailureAction: passthrough` lets the request through and with `ban` answers `a=ban,r=ratelimit-failure`; a `ratelimit` answer reaches `cscli metrics` as a drop with origin `plugin:ratelimit:<bucket>`; an owner with `rateLimitQuotaHeaders` true sends the four quota headers on allowed and denied responses under both algorithms, and one without it sends none; and an owner with `rateLimitAlgorithm: tokenBucket` admits `burst` requests at once, answers the next with 429 and a `Retry-After` equal to the refill time of one token, and admits again after that time. Each case SHALL use a client address no other case uses, so counters left in Dragonfly by an earlier run or case cannot change the result. The file SHALL be listed in one CI Pester domain.

#### Scenario: Deny after the limit on real Traefik
- **WHEN** a client sends `requests + 1` requests to a route whose `ratelimit` bucket allows `requests` per window
- **THEN** the last response is 429 with `Retry-After` equal to the counter's next admit (for 4 hits on a limit of 3 per minute: the time to the window end plus 30s, within 1s)
- **AND** the remediation header is `a=ban,r=ratelimit,b=<bucket>`

#### Scenario: Token bucket burst and refill on real Traefik
- **WHEN** a client sends `burst + 1` requests at once to a route whose owner sets `rateLimitAlgorithm: tokenBucket` and whose `ratelimit` bucket has `burst` 3, `requests: 1`, and `window: 5s`
- **THEN** the first 3 responses come from the backend
- **AND** the fourth is 429 with `Retry-After: 5` and remediation header `a=ban,r=ratelimit,b=<bucket>`
- **AND** after `Retry-After` seconds the next request from that client reaches the backend

#### Scenario: Redis down with passthrough
- **WHEN** the middleware points `rateLimitRedisHost` at a port where nothing listens and `rateLimitFailureAction` is `passthrough`
- **THEN** requests reach the backend

#### Scenario: Deny is a drop in cscli
- **WHEN** a `ratelimit` answer happens on a router with a LAPI client and a short metrics interval
- **THEN** `cscli metrics` for that bouncer shows a dropped count under origin `plugin:ratelimit:<bucket>`

#### Scenario: Quota headers on real Traefik
- **WHEN** the owners of the sliding-window route (3 per minute) and of the token-bucket route (`burst` 3, `requests: 1`, `window: 5s`) set `rateLimitQuotaHeaders` true
- **AND** a client sends requests to each route until it is denied
- **THEN** the first response of each has `X-RateLimit-Limit: 3` and `X-RateLimit-Remaining: 2`, with `X-RateLimit-Period` `60` and `15`
- **AND** the denied response of each has `X-RateLimit-Remaining: 0`
- **AND** `X-RateLimit-Reset` is the time to the window end on the first route and the time to a full bucket on the second, within 1s

#### Scenario: No quota headers on real Traefik
- **WHEN** a client requests a `bypassRateLimit` path of a route with the setting on, or a route that counts with the setting off
- **THEN** the response has none of the four headers

#### Scenario: Observed rate limit on real Traefik
- **WHEN** a client sends `requests + 1` requests to a router with `bouncerRateLimitObserveOnly: true`
- **THEN** every response comes from the backend
- **AND** the last one has `a=ban,r=ratelimit,b=<bucket>`, `rl=block`, and `m=observe` as its last member
- **AND** none has a quota header, although the owner sets `rateLimitQuotaHeaders` true

### Requirement: Real stack covers the shared rate-limit leg
The real-stack Pester suite SHALL run one rate-limit owner without `bouncerEnabled` and two subscribing middlewares on separate routers against Dragonfly, through the file provider. It SHALL prove one policy for both subscribers, a separate budget per subscriber, severance when the owner is removed and rebinding when it returns, and that an owner bucket edit binds a new client without resetting counters. Each case SHALL use its own client address.

#### Scenario: One policy on both subscribers
- **WHEN** a client sends `requests + 1` requests through subscriber A and another client does the same through subscriber B
- **THEN** both last responses carry the owner's `rateLimitStatusCode` and `a=ban,r=ratelimit,b=<bucket>`

#### Scenario: Separate budgets per subscriber
- **WHEN** a client exhausts the bucket through subscriber A
- **THEN** the same client's next `requests` requests through subscriber B reach the backend

#### Scenario: Owner removed, then restored
- **WHEN** the dynamic file drops the owner and the reclaim grace passes
- **THEN** subscribers pass requests through with `a=pass` and `rl=fail,rl-r=no-instance`
- **AND** Traefik logs `crowdsec bouncer unbound` with `"leg":"ratelimit"`
- **AND** each subscriber logs WARN `crowdsec bouncer rate limit owner unavailable` once for that removal
- **AND** when the owner is added back, the logs show `crowdsec bouncer bound` with `"leg":"ratelimit"` and an over-limit client is answered again
- **AND** each subscriber logs INFO `crowdsec bouncer rate limit owner available` once and no WARN, whether Traefik rebuilt it before or after the owner

#### Scenario: Bucket edit keeps the count
- **WHEN** a client sends `requests` requests through a subscriber, then the owner's bucket is raised to `requests + 2`
- **THEN** Traefik logs `crowdsec ratelimit instance started` with a new incarnation
- **AND** that client's next 2 requests reach the backend and the third is answered by the bucket

### Requirement: Real stack covers the LAPI live admission gate
`lapi_backoff.Tests.ps1`, in Pester domain `lapi`, SHALL cover one LAPI outage and recovery on a `live` route. Its LAPI host SHALL be compose service `lapi-flaky` (container `lapi-flaky-test`, nginx proxy to `crowdsec:8080`) that no other route uses. The route SHALL use its own bouncer key, a 10 s cooldown, and a 2 s LAPI timeout. `AfterAll` SHALL start the container again. The suite MUST NOT stop `crowdsec`.

#### Scenario: LAPI outage and recovery
- **WHEN** `lapi-flaky-test` is stopped and each request carries a fresh `X-Forwarded-For`
- **THEN** 5 requests answer HTTP 403 with `a=ban,r=lapi-failure`
- **AND** the next request answers HTTP 403 with `a=ban,r=lapi-backoff` well under the 2 s LAPI timeout
- **AND** after the container starts and the cooldown ends, a clean request reaches the origin
- **AND** Traefik logs exactly one `crowdsec lapi backoff started` and one `crowdsec lapi backoff ended` line for that outage

#### Scenario: Cause of a LAPI failure that passes
- **WHEN** `bouncerLapiFailureAction` is `passthrough`, and the router names an instance nobody shares, its `none` connection points to a closed port, or its key is not registered
- **THEN** the request reaches the origin with `a=pass,l=fail` and `l-r=no-instance`, `l-r=down`, or `l-r=http-403`, in that order, followed by `rl=off,as=off,ms=off`

### Requirement: Real stack covers the leg states in the verdict header
`waf_backoff.Tests.ps1` SHALL cover the leg states on one route of `dynamic/waf-backoff.yml` that uses the four legs on its own connections: LAPI on `crowdsec`, the rate limit on `dragonfly`, AppSec through `appsec-flaky`, and ModSec through `waf-flaky`. Every failure and backoff action of the two WAF legs SHALL be the default `passthrough`, with a 10 s cooldown.

#### Scenario: Healthy request
- **WHEN** a clean request hits the route with every container up
- **THEN** the origin answers with header `a=pass,l=ok,rl=ok,as=ok,ms=ok`
- **AND** Traefik's JSON access log carries that value for the request

#### Scenario: Action rules are named
- **WHEN** a clean request matches the `bypassModsec` rule `e2e-no-modsec` of the route
- **THEN** the origin answers with header `a=pass,rules=e2e-no-modsec,l=ok,rl=ok,as=ok,ms=bypass`, and the access log carries that value
- **AND** a request that matches the `ban` rule `e2e-deny` gets `a=ban,r=rules,rules=e2e-deny`
- **AND** a client in `bouncerClientTrustedIps` that requests the path of that `ban` rule reaches the origin with `a=pass,r=trusted`

#### Scenario: AppSec outage
- **WHEN** `appsec-flaky-test` is stopped
- **THEN** a clean request reaches the origin with `a=pass,l=ok,rl=ok,as=fail,as-r=down,ms=ok`
- **AND** a CRS payload is blocked with `a=ban,r=modsec,l=ok,rl=ok,as=fail,as-r=down,ms=block`
- **AND** once the gate has tripped, a clean request reaches the origin with `a=pass,l=ok,rl=ok,as=backoff,ms=ok`

#### Scenario: ModSec outage
- **WHEN** `waf-flaky-test` is stopped
- **THEN** a clean request reaches the origin with `a=pass,l=ok,rl=ok,as=ok,ms=fail,ms-r=down`
- **AND** once the gate has tripped, a clean request reaches the origin with `a=pass,l=ok,rl=ok,as=ok,ms=backoff`
