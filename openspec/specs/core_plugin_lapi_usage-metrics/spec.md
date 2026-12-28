## Purpose

CrowdsecConnection reports remediation-component usage metrics to CrowdSec LAPI `POST /v1/usage-metrics` so `cscli metrics show bouncers` can slice this plugin like official bouncers.

## Requirements

### Requirement: Dropped items use official labels
Each dropped request SHALL increment a `dropped` item with unit `request`. Labels SHALL include `ip_type` (`ipv4` or `ipv6`) from the `net.IP` `pkg/ip.GetRemoteIP` already yielded (`To4()` non-nil is ipv4, otherwise ipv6; empty when that parse is missing). The request path MUST NOT parse `RemoteAddr` again and MUST NOT classify `ip_type` by parsing the client string (`ip.Family` on the string). When the drop applies a LAPI, AppSec, or ModSec remediation, labels SHALL include `remediation` (`ban` or `captcha`). `origin` SHALL be the decision origin, except CrowdSec `lists` origin SHALL be sent as `lists:` plus the decision scenario. AppSec remediations SHALL use `origin=appsec`. A ModSec copied block SHALL use `origin=modsec` with `remediation=ban`. Drops with no CrowdSec decision SHALL send a plugin origin so they appear as `cscli metrics show bouncers` origin rows: `plugin:tech_cachefail` when a cache error is fail-closed; `plugin:tech_streamfail` when stream is unhealthy; `plugin:lapi_failure` for live LAPI errors; `plugin:appsec_failure` for AppSec failure-action; `plugin:modsec_failure` for ModSec failure-action. Those paths MUST NOT reuse `crowdsec`, `cscli`, `CAPI`, `appsec`, `modsec`, or `lists:`. Range-only cache hits SHALL send `origin` from the winning Range CIDR’s stored suffix when that suffix is present. A letter-only `range-index` line MAY omit `origin`. The plugin MUST NOT send a `scenario` item label, including when the DecisionStore has interned the raw LAPI scenario. The plugin MUST NOT send `labels.type=traefik_plugin`.

#### Scenario: List decision drop
- **WHEN** a request is banned by a decision whose origin is `lists` and scenario is `firehol_level1`
- **THEN** the next usage-metrics POST includes a `dropped` item with `origin=lists:firehol_level1`, `ip_type` of the client, and `remediation=ban`

#### Scenario: Range-only stream drop uses stored origin
- **WHEN** stream has a Range ban whose origin is `crowdsec` and the client IP is inside that CIDR with no Ip or header hit
- **THEN** the `dropped` item has `origin=crowdsec` and `remediation=ban`

#### Scenario: Letter-only Range line omits origin
- **WHEN** `range-index` holds only `cidr=t` for a containing ban and the client IP has no Ip or header hit
- **THEN** the request is still banned and the `dropped` item MAY omit `origin`

#### Scenario: AppSec drop
- **WHEN** AppSec remediates the request
- **THEN** the `dropped` item has `origin=appsec`

#### Scenario: GetRemoteIP error is not a drop
- **WHEN** `GetRemoteIP` returns an error
- **THEN** the response status is 502
- **AND** no `dropped` item is recorded for that request

#### Scenario: Cache fail-closed uses plugin origin
- **WHEN** the bouncer bans because a LAPI Redis cache read failed and `bouncerLapiRedisFailureAction` is `ban`
- **THEN** the `dropped` item has `origin=plugin:tech_cachefail`

#### Scenario: Stream unhealthy uses plugin origin
- **WHEN** stream is unhealthy and the failure action bans
- **THEN** the `dropped` item has `origin=plugin:tech_streamfail`

#### Scenario: Live LAPI failure uses plugin origin
- **WHEN** live lookup fails and the failure action bans
- **THEN** the `dropped` item has `origin=plugin:lapi_failure`

#### Scenario: AppSec failure-action uses plugin origin
- **WHEN** AppSec is unreachable and the failure action bans
- **THEN** the `dropped` item has `origin=plugin:appsec_failure`

#### Scenario: ModSec block and failure-action origins
- **WHEN** the CRS sidecar blocks the request
- **THEN** the `dropped` item has `origin=modsec` and `remediation=ban`
- **AND** when the sidecar is unreachable and `bouncerModsecFailureAction` bans, the `dropped` item has `origin=plugin:modsec_failure`

#### Scenario: Interned scenario is not a label
- **WHEN** stream has interned a raw LAPI scenario on an Ip ban and that ban drops a request
- **THEN** the `dropped` item has no `scenario` label
- **AND** `origin` is still the folded metrics origin

### Requirement: Processed counts every handled request
Each request the bouncer handles (trusted-IP bypass, pass, and drop) SHALL increment `processed` with unit `request` and label `ip_type` only, classified from the `net.IP` GetRemoteIP already yielded (`To4()` non-nil is ipv4, otherwise ipv6; empty when that parse is missing). Disabled middleware MUST NOT increment. `processed` MUST NOT send `origin`. The request path MUST NOT classify `processed` `ip_type` by parsing the client string.

#### Scenario: Allowed request is processed
- **WHEN** a non-trusted client is allowed through
- **THEN** the next POST includes `processed` with that client's `ip_type`

### Requirement: Active decisions are a stream/alone gauge
In stream and alone modes, `active_decisions` SHALL be a gauge (unit `ip`) of Ip and header-scope decision records this connection currently applies, labeled `origin` (lists-rewritten) and `ip_type` of the decision value. Range CIDRs SHALL be omitted from this gauge until Range exact-CIDR forget lands. Live, none, and AppSec-only modes SHALL omit `active_decisions`. The gauge MUST NOT expand a CIDR into host addresses. Counts SHALL come from a DecisionStore snapshot at POST, not from a reporter-held per-slot map. Memory SHALL recount after PublishTick builds the published snapshot (expiry sweep included). Redis `ActiveCounts` SHALL be empty.

#### Scenario: Stream IP ban is counted
- **WHEN** stream applies one Ip ban whose value is `1.2.3.4` and origin is `crowdsec`
- **THEN** `active_decisions` includes 1 with `origin=crowdsec` and `ip_type=ipv4`

#### Scenario: Range CIDR is omitted from the gauge
- **WHEN** stream applies one Range ban whose value is `10.0.0.0/8` and origin is `crowdsec`
- **THEN** the next `active_decisions` window does not include that CIDR

### Requirement: Envelope identity
The remediation-component object SHALL send `version` from the plugin version, `type` `bouncer`, `name` `traefik_plugin`, `feature_flags` as an empty JSON array, and `utc_startup_timestamp` from connection start (MUST NOT be `time.Now()` at each push). User-Agent SHALL remain `Crowdsec-Bouncer-Traefik-Plugin/<version>`. `metrics` SHALL be a JSON array of windows. The plugin version SHALL be the value `version.go` defines and the module-root constructor passes into the LAPI Client.

#### Scenario: Startup timestamp is stable
- **WHEN** two usage-metrics POSTs occur from the same connection
- **THEN** both send the same `utc_startup_timestamp`

#### Scenario: Usage-metrics version is the plugin version
- **WHEN** a LAPI Client constructed with plugin version `v9.9.9-test` POSTs usage-metrics
- **THEN** `remediation_components[0].version` is `v9.9.9-test`

#### Scenario: LAPI User-Agent includes the plugin version
- **WHEN** that Client sends a LAPI HTTP request (including usage-metrics)
- **THEN** the request `User-Agent` is `Crowdsec-Bouncer-Traefik-Plugin/v9.9.9-test`

#### Scenario: Constructor reports version.go
- **WHEN** the module-root constructor builds a LAPI-backed middleware
- **THEN** LAPI requests use `User-Agent` `Crowdsec-Bouncer-Traefik-Plugin/` plus the `pluginVersion` string in `version.go`
- **AND** that assertion MUST NOT hardcode a release number

### Requirement: MetricsReporter owns the usage-metrics window
The dropped window, processed atomics, last successful push time, and the POST/restore path SHALL live on a `MetricsReporter` that `Client` holds. `Client` MUST NOT keep those window fields on itself. The reporter MUST NOT keep `activeDecisionSlots` or `activeDecisionsByOriginIPType`. `IncProcessed`, `IncDropped`, `reportMetrics`, and `drainMetrics` SHALL remain `Client` methods that forward to that reporter. Envelope identity (`utc_startup_timestamp`, plugin version, mode) SHALL be snapshotted onto the reporter at construct and MUST NOT be `time.Now()` at each push. Stream/alone `reportMetrics` SHALL snapshot DecisionStore active counts and MUST NOT restore those counts on a failed POST (they are a gauge, not a window counter).

#### Scenario: Window survives transport replace
- **WHEN** a Client has unsent dropped or processed counts and a later bind replaces LAPI HTTP+auth
- **THEN** the next usage-metrics POST still includes those counts
- **AND** the POST uses the replaced transport

#### Scenario: Startup timestamp stays on the reporter
- **WHEN** two usage-metrics POSTs occur from the same Client
- **THEN** both send the same `utc_startup_timestamp`
- **AND** that value is the construct snapshot, not `time.Now()` at push

### Requirement: Usage-metrics POST uses the replaceable LAPI transport
The reporter SHALL POST `v1/usage-metrics` through the Client LAPI query that loads the current transport on every call. The reporter MUST NOT store `*http.Client`. New atomic fields MUST use `atomic.Value` with a Yaegi why-comment, not `atomic.Pointer[T]`. Write-once Client scalars, including `metricsInterval`, MUST NOT become mutable.

#### Scenario: POST after transport replace
- **WHEN** `AdoptTransport` stores a new transport and a usage-metrics POST runs
- **THEN** the request uses that transport’s HTTP client and auth header
- **AND** the reporter has no `*http.Client` field

### Requirement: Usage-metrics share the Client reclaim lifetime
`Client` SHALL hold one `MetricsReporter` on the same reclaim table entry as the stream cursor. `Sleep`, `Wake`, and `Close` SHALL start and stop the existing metrics loop as an `AfterFunc` poll timer, the same helper as the stream loop (`core_plugin_lapi_stream-single-flight`). The metrics loop MUST NOT use a `select` statement. Implementations MUST NOT copy upstream PR 399’s `for range ticker.C` (`Ticker.Stop` does not close `C`). The plugin MUST NOT open a second reclaim entry or a second metrics loop for usage-metrics. `metricsInterval` SHALL stay a write-once Client scalar. `drainMetrics` SHALL no-op when that interval is `<= 0`. Sleep SHALL POST remaining counters asynchronously. Close SHALL POST them synchronously before idle HTTP is closed. A failed POST SHALL restore the window for the next drain or poll.

#### Scenario: Sleep drains on the same Client
- **WHEN** the last constructor context ends and reclaim Sleeps
- **THEN** the existing metrics poll timer stops
- **AND** remaining window counters POST asynchronously
- **AND** no second reclaim key is created for metrics

#### Scenario: Wake resumes the same ticker
- **WHEN** Open during grace Wakes the same Client and `metricsInterval` is greater than 0
- **THEN** a metrics poll timer starts
- **AND** the reporter field is the same instance

#### Scenario: Metrics ticker stays on its own channel
- **WHEN** several Clients run metrics poll timers concurrently under yaegi v0.16.1
- **AND** one Client stops its metrics timer
- **THEN** the other Clients' metrics timers keep running

#### Scenario: Close stops the metrics ticker
- **WHEN** Close stops the metrics poll timer
- **THEN** that timer runs `work()` no more after any fire already in progress
- **AND** remaining window counters POST synchronously before idle HTTP is closed

### Requirement: Active-decision slots store intern id and family
In stream and alone modes, DecisionStore SHALL keep compact origin-id × family counts. The reporter MUST NOT keep a per-slot forget map. `reportMetrics` SHALL snapshot store counts and send lists-rewritten origin names via `OriginName` at POST. When intern overflowed, that origin id is `0` and `OriginName` is empty (no leftover origin string). Live, none, and AppSec-only modes SHALL omit `active_decisions` items. DecisionStore SHALL own the origin intern table and the scenario intern table; the reporter MUST NOT own either intern table. Stream apply MUST NOT remember or forget Ip, header, or Range keys on the reporter. PutMany and DeleteMany SHALL Peek then adjust those counts on the Store; engines MUST NOT increment or decrement.

#### Scenario: Stream IP ban still posts origin name
- **WHEN** stream applies one Ip ban whose value is `1.2.3.4` and origin is `crowdsec`
- **THEN** `active_decisions` includes 1 with `origin=crowdsec` and `ip_type=ipv4`

#### Scenario: Forget drops that slot
- **WHEN** stream later deletes that same Ip slot
- **THEN** the next `active_decisions` window omits that record

#### Scenario: Overflow posts empty origin name
- **WHEN** intern overflowed and stream applies an Ip ban
- **THEN** `active_decisions` origin for that slot is empty

### Requirement: Action-rule drops use plugin origin
When the bouncer remediates because a matching `bouncerActionRules` row applied ban or captcha, the `dropped` item SHALL send `origin=plugin:rules:<name>` of the first matching row of that winning kind. It MUST NOT reuse `crowdsec`, `cscli`, `CAPI`, `appsec`, `lists:`, `plugin:forced_decision`, or the tech/lapi/appsec failure origins. Ban and captcha remediations still send `remediation=ban` or `remediation=captcha`. A skip-to-next MUST NOT increment `dropped`. A gated-OK captcha that reaches the next handler MUST NOT increment `dropped` for that rule. LAPI, AppSec, and fail-closed drops after a solved captcha rule SHALL keep that leg's origin, not `plugin:rules:`. An unusable captcha client on a captcha rule SHALL still send `origin=plugin:rules:<name>` with `remediation=ban`.

#### Scenario: Action-rule ban drop uses plugin origin
- **WHEN** a non-trusted client is banned because a matching action rule applied ban
- **THEN** the `dropped` item has `origin=plugin:rules:<name>` of that ban row and `remediation=ban`

#### Scenario: Action-rule captcha drop uses plugin origin
- **WHEN** a non-trusted client is shown captcha because a matching action rule applied captcha and the gate cookie is not valid
- **THEN** the `dropped` item has `origin=plugin:rules:<name>` of that captcha row and `remediation=captcha`

#### Scenario: Skip does not drop
- **WHEN** a matching action rule skips both legs and no captcha or ban is applied
- **THEN** the next usage-metrics POST does not include a `dropped` item for that skip

#### Scenario: LAPI ban after a solved captcha rule keeps LAPI origin
- **WHEN** a captcha rule matched, the captcha gate cookie is valid, and LAPI lookup is ban
- **THEN** the `dropped` item has the LAPI origin and `remediation=ban`
- **AND** it does not use `plugin:rules:`

### Requirement: Dropped items also send a byte series
Each remediating drop SHALL increment a `dropped` item with unit `byte` in the same usage-metrics window as the `dropped` item with unit `request`. The request series SHALL remain. Labels on the byte item SHALL include `origin` and `ip_type` with the same values as that paired request item, and MUST NOT include `remediation`. The byte value SHALL be the inbound request's size estimate owned by that request cluster: `len` of `RequestURI`, `len` of the server-lifted `Host` field, `len` of each Header map key once plus `len` of each header value, plus the declared `ContentLength` when it is `>= 0`. When `ContentLength` is greater than 50 mebibytes (`50 * 1024 * 1024`), that part SHALL count 50 mebibytes. When `ContentLength` is `-1`, that part SHALL add nothing. The estimate MUST NOT read `Body`. The estimate MUST NOT reconstruct a wire image (`httputil.DumpRequest`, `Request.Write`, method, version, CRLF, or colon-space). Host SHALL be the lifted `Host` field only; the path MUST NOT parse `:authority`, `X-Forwarded-Host`, or `Header["Host"]`.

#### Scenario: Ban drop posts both series
- **WHEN** a request is banned
- **THEN** the next usage-metrics POST includes a `dropped` item with unit `request` and a `dropped` item with unit `byte`
- **AND** both items share that drop's `origin` and `ip_type`
- **AND** the byte item has no `remediation` label

#### Scenario: Byte value uses named fields
- **WHEN** a remediating drop has `RequestURI` `/a`, Host `h`, one Header entry `X-A` with value `b`, and `ContentLength` 10
- **THEN** the `dropped` / `byte` item value is `len("/a") + len("h") + len("X-A") + len("b") + 10`

#### Scenario: ContentLength above the cap
- **WHEN** a remediating drop reports `ContentLength` greater than `50 * 1024 * 1024`
- **THEN** the ContentLength part of the `dropped` / `byte` value is `50 * 1024 * 1024`

#### Scenario: Unknown body length adds nothing
- **WHEN** a remediating drop has `ContentLength` `-1`
- **THEN** the `dropped` / `byte` value does not include a body contribution
- **AND** the path does not read `Body`

### Requirement: Byte window counters saturate
The running `dropped` / `byte` counters in the usage-metrics window (the values summed until the next successful POST, including a failed POST that restores those keys) SHALL saturate at the maximum of the counter type instead of wrapping. A single request's capped estimate MUST fit that type.

#### Scenario: Add that would overflow stays at maximum
- **WHEN** adding a byte delta would exceed the counter maximum
- **THEN** the stored `dropped` / `byte` window value is that maximum

#### Scenario: Failed POST restore saturates
- **WHEN** a failed POST restores `dropped` / `byte` window keys whose sum would overflow
- **THEN** those keys stay at the counter maximum

### Requirement: Rate-limit drops use plugin origins
When a LAPI client is bound to the router that charged the request, a rate-limit bucket that answers SHALL count one drop (request and byte series) with origin `plugin:ratelimit:<bucket name>` and the client's IP type: remediation `ban` for a `ratelimit` answer, including a `captcha` bucket answered as `ratelimit` (a `bypassCaptcha` rule or no usable captcha), and remediation `captcha` when a `captcha` bucket serves the challenge page. A challenge-form POST that the rate-limit step hands to the captcha gate SHALL count one drop with origin `plugin:ratelimit` (no bucket answered) and remediation `captcha` when the client holds no valid gate cookie (the challenge page again, or the solved redirect after a valid answer), as the captcha writer records every leg's form answer. A rate-limit failure action `ban` or `captcha` SHALL count one drop with origin `plugin:ratelimit_failure` and remediation `ban` or `captcha` as served (a captcha downgraded to a ban counts as `ban`). A `log` bucket over its limit, a `bypassRateLimit` skip, a widget asset that continues as the captcha page's own traffic, a client whose valid captcha gate lets it through, failure action `passthrough`, a missing rate-limit client, and a request that a `bypassCaptcha` rule let through on the failure action SHALL NOT count a drop. When no LAPI client is bound, nothing SHALL be counted, as for action-rule drops.

#### Scenario: Deny drop uses the bucket origin
- **WHEN** `ratelimit` bucket `login` answers an IPv4 client on a router with a bound LAPI client
- **THEN** usage metrics count one `dropped` with origin `plugin:ratelimit:login`, remediation `ban`, and ip type `ipv4`

#### Scenario: Failure-action ban uses the failure origin
- **WHEN** the rate-limit counter returns an error and `rateLimitFailureAction` is `ban`
- **THEN** usage metrics count one `dropped` with origin `plugin:ratelimit_failure` and remediation `ban`

#### Scenario: Log bucket is not a drop
- **WHEN** only a `log` bucket is over its limit
- **THEN** usage-metrics `dropped` is not incremented
- **AND** `processed` is incremented once

#### Scenario: Captcha bucket challenge is a captcha drop
- **WHEN** `captcha` bucket `per-ip-soft` serves the challenge page on a router with a bound LAPI client
- **THEN** usage metrics count one `dropped` with origin `plugin:ratelimit:per-ip-soft` and remediation `captcha`

#### Scenario: Captcha bucket answered as a rate limit is a ban drop
- **WHEN** `captcha` bucket `per-ip-soft` answers as `ratelimit` because a `bypassCaptcha` rule matched
- **THEN** usage metrics count one `dropped` with origin `plugin:ratelimit:per-ip-soft` and remediation `ban`
