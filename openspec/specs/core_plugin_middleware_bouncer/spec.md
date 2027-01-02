## Purpose

Traefik Yaegi loads `CreateConfig` and `New` from the module-root package. `New` binds its reclaim holders to a context derived from the constructor context, works on a snapshot of the config Traefik owns, and returns a per-router Bouncer that holds bound clients as `atomic.Value` fields, applies request policy, and MUST NOT start a process-wide stream ticker.

## Requirements

### Requirement: Yaegi constructors stay on the module-root package
The plugin SHALL export `CreateConfig` and `New` from the package Traefik loads for `.traefik.yml` `import` (the module root). `New` SHALL take Traefik’s constructor context and MUST NOT ignore it.

#### Scenario: Fork import still constructs
- **WHEN** Traefik loads `github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin`
- **THEN** `CreateConfig` and `New` exist on that package
- **AND** `New` receives a non-ignored context used as the reclaim holder

### Requirement: Bouncer binds clients through atomic late bind
The per-router bouncer SHALL hold five optional bound clients as `atomic.Value` fields (LAPI, AppSec, captcha, ModSec, and the rate limit), each able to hold a typed nil. Each field's stored concrete type SHALL stay `*reclaim.Box` (Yaegi). On every Watch publish into a bound field, the bouncer SHALL `Store` a new `*reclaim.Box{Value: .}` and MUST NOT assign `Box.Value` in place on a Box already published in that field. `ServeHTTP` SHALL `Load` those fields only and MUST NOT resolve instance names, Peek slot tables, or Open clients on the request path. Subscribers MUST NOT Bind reclaim on those clients. The bouncer SHALL read `lapiMode` from the loaded LAPI client on each request, not from a copy taken at `New`. When `bouncerEnabled` is false the handler SHALL call `next` without applying decisions while owners may still Open and publish.

#### Scenario: Nil LAPI client uses failure action for that leg
- **WHEN** the bouncer subscribed to LAPI but the loaded value is empty
- **THEN** the request uses that router's LAPI failure action for the LAPI leg
- **AND** no panic occurs

#### Scenario: Mode follows published client swap
- **WHEN** a subscriber's bound LAPI client changes from stream to live via Publish
- **THEN** the next request branches on the newly loaded client's mode

#### Scenario: Captcha binding is Load-only
- **WHEN** the bouncer subscribed to captcha
- **THEN** `ServeHTTP` Loads the captcha `atomic.Value` only
- **AND** it does not Open or reconstruct a captcha client on the request path

#### Scenario: ModSec binding is Load-only
- **WHEN** the bouncer subscribed to ModSec
- **THEN** `ServeHTTP` Loads the ModSec `atomic.Value` only
- **AND** it does not Open or reconstruct a ModSec client on the request path

#### Scenario: Rate-limit binding is Load-only
- **WHEN** the bouncer subscribed to a rate-limit instance
- **THEN** `ServeHTTP` Loads the rate-limit `atomic.Value` only
- **AND** it does not Open a rate-limit client, dial Redis, or compile buckets on the request path

#### Scenario: Bind update publishes a new Box
- **WHEN** a Watch notice updates an already-bound LAPI, AppSec, captcha, ModSec, or rate-limit field
- **THEN** the field's `atomic.Value` Stores a new `*reclaim.Box`
- **AND** the previous Box's `Value` field is not written in place
- **AND** concurrent ServeHTTP Unbox of that field does not panic from a torn `any`

### Requirement: A missing subscribed client uses that leg's failure action
A missing subscribed LAPI client SHALL use this router's LAPI failure action. A missing subscribed AppSec client SHALL use this router's AppSec failure action when the request reaches AppSec. A missing subscribed captcha client SHALL ban a captcha verdict. A missing subscribed ModSec client SHALL use this router's `bouncerModsecFailureAction` when the request reaches ModSec. A missing subscribed rate-limit client SHALL charge no bucket and the request SHALL continue to the AppSec step; the router has no rate-limit failure action of its own, because the policy is the owner's, and it logs the loss once (`core_plugin_ratelimit_client` "A subscriber logs the loss and return of its rate-limit owner"). The other legs log the loss once too ("A subscriber logs the loss and return of a connection"). `New` MUST NOT wait for a client to be published. A leg the bouncer did not subscribe to is not part of that check.

#### Scenario: AppSec-only subscriber ignores a missing LAPI client
- **WHEN** the bouncer subscribes only to AppSec and LAPI is not subscribed
- **THEN** a missing LAPI client does not by itself remediate the request

#### Scenario: Missing AppSec uses the AppSec failure action
- **WHEN** the bouncer subscribes to LAPI and AppSec, LAPI is published, and AppSec is not
- **AND** the request reaches AppSec
- **THEN** the AppSec failure action applies

#### Scenario: Unpublished subscribed captcha bans a captcha verdict
- **WHEN** the bouncer subscribes to captcha, captcha is not published, and the verdict is captcha
- **THEN** the response is a ban

#### Scenario: Missing ModSec uses the ModSec failure action
- **WHEN** the bouncer subscribes to ModSec, ModSec is not published, and `bouncerModsecFailureAction` is `ban`
- **AND** the request reaches ModSec
- **THEN** the response is the ban template with `a=ban,r=modsec-failure`

#### Scenario: Missing ModSec with the default passes
- **WHEN** the bouncer subscribes to ModSec, ModSec is not published, and `bouncerModsecFailureAction` is omitted
- **AND** the request reaches ModSec
- **THEN** the request reaches `next`

#### Scenario: Missing rate-limit client charges nothing
- **WHEN** the bouncer subscribes to rate-limit instance `shared` and no owner publishes it, or its owner went away
- **THEN** the request continues to the AppSec step, with verdict header `a=pass` when a header name is set
- **AND** no rate-limit drop is counted
- **AND** no WARN is logged for the request itself

### Requirement: A subscriber logs the loss and return of a connection
A router that subscribes to a LAPI, rate-limit, AppSec, ModSec, or captcha instance SHALL log WARN `crowdsec bouncer connection unavailable` (`traefikName`, `leg`, `instanceName`) once each time that leg moves to no published client, including a router built before its owner or naming an instance no loaded middleware shares, whether or not `Watch` delivers that first empty value (`New` traces a subscribed leg `Watch` delivered nothing to as unbound). It SHALL log INFO `crowdsec bouncer connection available` (`traefikName`, `leg`, `instanceName`, the bound client's `incarnation`) once, on the first bind of that leg after that WARN. Neither line SHALL be logged per request, on a repeated delivery of the same state, or when one client replaces another. Each build of a router SHALL log its own lines: a router rebuilt while the leg is still missing SHALL log the WARN again, and a router built while the connection is published SHALL log neither line. What a request gets is unchanged ("A missing subscribed client uses that leg's failure action").

#### Scenario: A misspelled LAPI instance name warns once
- **WHEN** router `app-a` subscribes to LAPI instance `shared` and no loaded middleware publishes `shared`
- **THEN** WARN `crowdsec bouncer connection unavailable` with `traefikName` `app-a`, `leg` `lapi`, and `instanceName` `shared` is logged once, when `New` returns
- **AND** the same holds compiled into Traefik, whose `Watch` delivers nothing for that name, and under Traefik's interpreter, whose `Watch` delivers the typed nil: one WARN, never two
- **AND** every request gets the LAPI failure action without another WARN

#### Scenario: The connection returns
- **WHEN** that router later binds a published LAPI client
- **THEN** INFO `crowdsec bouncer connection available` with the client's `incarnation` is logged once
- **AND** binding the same client again or a replacing client logs neither line

#### Scenario: A rebuild during the outage warns again
- **WHEN** a Traefik reload builds a new `app-a` while `shared` is still unpublished
- **THEN** the new `app-a` logs the WARN once
- **AND** an `app-a` built after `shared` is published logs neither line

#### Scenario: Each leg logs its own lines
- **WHEN** `app-a` misses both its LAPI and its ModSec instance and only LAPI is published again
- **THEN** one WARN is logged per leg and one INFO for `lapi` only

### Requirement: Bouncer does not own the stream ticker
The per-router bouncer SHALL handle request policy (trusted IPs, ban/captcha pages, whether AppSec runs on pass, action rules, LAPI failure action, LAPI Redis failure action, and live-cache TTL) and MUST NOT start a process-wide stream ticker. Stream polling remains on the LAPI Client opened by an owner middleware.

#### Scenario: Second subscriber does not start a second ticker
- **WHEN** two bouncing middlewares subscribe to the same published LAPI stream client
- **THEN** only one stream ticker runs for that client incarnation

### Requirement: A failed New releases the holders it already opened
`New` SHALL bind every reclaim `Open` it makes (decision store, LAPI client, AppSec client, captcha client, ModSec client) to one context derived from the constructor context, and SHALL release that context on every path where it returns an error. A constructor that fails after an earlier `Open` succeeded MUST NOT leave that incarnation held: with zero table grace its `Close` hook SHALL run, and a stream ticker it started MUST NOT keep polling LAPI. The derived context SHALL stay a child of the constructor context, so cancelling Traefik's context still releases the holders of a `New` that succeeded. The success path MUST NOT release it.

#### Scenario: AppSec Open fails after a stream client was opened
- **WHEN** `lapiMode` is `stream`, the LAPI stream client opens, and `appsec.Open` then fails
- **THEN** `New` returns that error
- **AND** the LAPI incarnation is no longer held
- **AND** its stream ticker stops polling LAPI

#### Scenario: A successful New keeps its holder
- **WHEN** `New` returns a handler
- **THEN** the incarnations it opened are still held
- **AND** cancelling the constructor context releases them

#### Scenario: Captcha Open fails after LAPI was opened
- **WHEN** LAPI Opens and captcha Open then fails
- **THEN** `New` returns that error
- **AND** the LAPI incarnation is no longer held

#### Scenario: ModSec Open fails after LAPI was opened
- **WHEN** LAPI Opens and ModSec Open then fails
- **THEN** `New` returns that error
- **AND** the LAPI incarnation is no longer held

### Requirement: New does not mutate the caller's Config
`New` SHALL snapshot the `*configuration.Config` Traefik passes before it normalises or resolves anything, and SHALL pass that snapshot to `lapi.Prepare`, `appsec.Prepare`, `captcha.Prepare`, `modsecurity.Prepare`, the reclaim `Open` calls, and `bouncer.New`. After `New` returns, the caller's struct MUST NOT carry a normalised `logLevel`, a resolved `lapiKey` or `lapiRedisPassword`, a resolved `appsecKey`, or alone-mode's rewritten `lapiHost` and forced `lapiUpdateIntervalSeconds`. The snapshot is a shallow copy: `Config`'s slice and map fields stay shared with the caller, and the copy site SHALL say so.

#### Scenario: Resolved secrets stay out of the caller's struct
- **WHEN** `New` succeeds with a `lapiKey` that resolves from a file and a lower-case `logLevel`
- **THEN** the caller's `*Config` still holds the unresolved key and the original `logLevel`

### Requirement: Captcha siteverify Timeout is the captcha duration
When an owning middleware constructs the captcha provider `http.Client`, that client’s `Timeout` SHALL be the parsed `config.CaptchaSiteverifyHTTPTimeout`. The captcha instance identity SHALL carry that parsed `time.Duration`. It MUST NOT read a shared or inherited timeout. Subscribers SHALL use the published client and MUST NOT construct a second siteverify client from leftover keys. `pkg/captcha` SHALL keep local parameter names (`siteKey`, `secretKey`, `gateSecret`); the owner SHALL pass `CaptchaSiteKey` into those arguments and MUST NOT grow a `bouncer` field on captcha.

#### Scenario: Captcha knob sets siteverify Timeout
- **WHEN** a captcha owner Opens with a captcha provider set and `captchaSiteverifyHttpTimeout` `1s`
- **THEN** the stored captcha siteverify `http.Client` Timeout is 1 second

#### Scenario: Captcha omit uses the captcha default
- **WHEN** a captcha owner Opens with a captcha provider set and the captcha timeout omitted
- **THEN** the stored captcha siteverify `http.Client` Timeout is 10 seconds

#### Scenario: Two subscribers share one siteverify client
- **WHEN** two bouncing middlewares subscribe to the same published captcha instance
- **THEN** both use that instance's siteverify `http.Client`
- **AND** neither constructs a local captcha client

### Requirement: Live stream and alone lookup uses one Store entry
When `lapiMode` is live, stream, or alone, and no matching action rule skipped LAPI and no matching action rule banned, the bouncer SHALL resolve memoized remediation through one `lapi.Client.LookupRemediation` that delegates to `Store.LookupRemediation`. It MUST NOT call `UsesLiveSnapshot`, MUST NOT branch between a live snapshot and a cache Client, and MUST NOT duplicate merge semantics in the bouncer. Stream and alone miss SHALL fall through to stream-healthy / failure-action. Live miss SHALL call `LiveLookup`, which returns `(kind, origin, error)` fields. None mode SHALL call `LiveLookup` every request (no memo read) unless a matching action rule skipped LAPI or a matching action rule banned. Action-rule skip and ban are owned by the action-rules requirement on this leaf; this lookup requirement MUST NOT restate those SHALL. `bouncer.New` SHALL copy `LapiDefaultDecisionSeconds` onto `Bouncer.defaultDecisionSeconds` and pass that into `LiveLookup`; the parameter name SHALL stay `defaultDecisionSeconds`.

#### Scenario: Stream mode uses Store lookup
- **WHEN** a stream bouncer handles a request and the DecisionStore is memory-backed
- **AND** no matching action rule skipped LAPI
- **AND** no matching action rule banned
- **THEN** remediation is resolved through `LookupRemediation` only

#### Scenario: Stream mode Redis uses the same entry
- **WHEN** a stream bouncer handles a request and the DecisionStore is Redis-backed
- **AND** no matching action rule skipped LAPI
- **AND** no matching action rule banned
- **THEN** remediation is resolved through the same `LookupRemediation`

#### Scenario: Live memo then LiveLookup
- **WHEN** `lapiMode` is live and the Store misses
- **AND** no matching action rule skipped LAPI
- **AND** no matching action rule banned
- **THEN** the bouncer calls `LiveLookup` and remediates from kind and origin fields

#### Scenario: None mode skips Store memo
- **WHEN** `lapiMode` is none
- **AND** no matching action rule skipped LAPI
- **AND** no matching action rule banned
- **THEN** the bouncer does not use a Store hit as the primary remediation check
- **AND** it calls `LiveLookup` for kind and origin

### Requirement: Client disconnect during AppSec body buffer is not a ban
When AppSec `Query` returns `ErrClientDisconnected`, the bouncer SHALL stop without calling origin, SHALL NOT write a ban template or `BouncerRemediationStatusCode`, and SHALL NOT increment LAPI dropped-request metrics. It SHALL log the disconnect at TRACE only. When `bouncerRemediationHeadersCustomName` is set, it SHALL set that response header to `a=error,r=client-disconnected` (kind `error`, reason `client-disconnected`). It SHALL answer HTTP 499 `Client Closed Request`, the status Traefik usually answers without this middleware: with no status, net/http sends an empty 200 that a client still reading takes for success. `bouncerAppsecFailureAction` SHALL NOT change this path.

#### Scenario: Canceled upload is not a CrowdSec 403
- **WHEN** AppSec is enabled and the client disconnects while the readable body is buffered
- **THEN** origin is not called
- **AND** the response is HTTP 499, not a ban
- **AND** if `bouncerRemediationHeadersCustomName` is `X-Remediation` the response header value is `a=error,r=client-disconnected`

### Requirement: A ban or AppSec page the client did not wait for is recorded as 499
When the inbound request context is already canceled before a ban page or a relayed AppSec page is written, the bouncer SHALL answer HTTP 499 `Client Closed Request` without the page, its cookies, or its headers. When writing the page fails and the inbound request context is canceled, the bouncer SHALL call `WriteHeader(499)` on the response, so an access log that keeps the last status shows it, and SHALL NOT log. In both cases the remediation header SHALL keep the verdict, LAPI dropped-request metrics SHALL count it, and origin SHALL NOT be called. A write that fails with `os.ErrDeadlineExceeded`, or while the request context is not canceled, SHALL keep the status already sent and log one WARN.

#### Scenario: Client leaves in the middle of a challenge page
- **WHEN** AppSec returns a challenge page and the client leaves before it is fully written
- **THEN** the last status given to the response writer is 499
- **AND** if `bouncerRemediationHeadersCustomName` is `X-Remediation` the response header value is `a=captcha,r=challenge`
- **AND** no WARN is logged

#### Scenario: Client leaves before a ban page
- **WHEN** a request is banned and its context is already canceled
- **THEN** the response is HTTP 499 without the ban page
- **AND** if `bouncerRemediationHeadersCustomName` is `X-Remediation` the response header value is the ban verdict

#### Scenario: Entry point writeTimeout cuts a page
- **WHEN** the page write fails with `os.ErrDeadlineExceeded`
- **THEN** the status stays the one already sent
- **AND** one WARN is logged

### Requirement: Upload cut by the server read timeout is an error, not a ban
When a WAF leg returns `ErrServerReadTimeout` (the entry point `readTimeout` cut the client body), the bouncer SHALL answer an error status without calling origin: HTTP 499 `Client Closed Request` when the inbound request context is canceled (HTTP/1.1, the status Traefik usually answers without this middleware), and HTTP 400 `Bad Request` otherwise (HTTP/2). It SHALL NOT write a ban template or `BouncerRemediationStatusCode`, and SHALL NOT increment LAPI dropped-request metrics. It SHALL log at TRACE only. When `bouncerRemediationHeadersCustomName` is set, it SHALL set that response header to `a=error,r=server-read-timeout` on both protocols. The leg's failure action SHALL NOT change this path.

#### Scenario: Slow HTTP/1.1 upload past the entry point readTimeout
- **WHEN** AppSec or ModSec is enabled and `readTimeout` fires while an HTTP/1.1 body is buffered
- **THEN** the client receives HTTP 499, never an empty 200
- **AND** origin and the WAF are not called
- **AND** if `bouncerRemediationHeadersCustomName` is `X-Remediation` the response header value is `a=error,r=server-read-timeout`

#### Scenario: Slow HTTP/2 upload past the entry point readTimeout
- **WHEN** AppSec or ModSec is enabled and `readTimeout` fires while an HTTP/2 body is buffered
- **THEN** the client receives HTTP 400
- **AND** if `bouncerRemediationHeadersCustomName` is `X-Remediation` the response header value is `a=error,r=server-read-timeout`

### Requirement: Client body read failure during AppSec body buffer is a 400, not a ban
When AppSec `Query` returns `ErrClientBodyRead`, the bouncer SHALL answer HTTP 400 `Bad Request` without calling origin. It SHALL NOT write a ban template or `BouncerRemediationStatusCode`, and SHALL NOT increment LAPI dropped-request metrics. It SHALL log the read error at DEBUG. When `bouncerRemediationHeadersCustomName` is set, it SHALL set that response header to `a=error,r=client-body-read` (kind `error`, reason `client-body-read`). `bouncerAppsecFailureAction` SHALL NOT change this path.

#### Scenario: Broken body is not a CrowdSec 403
- **WHEN** AppSec is enabled and the readable body cannot be read whole while the client is still connected, for a reason other than the server read timeout
- **THEN** origin is not called
- **AND** the response is HTTP 400, not a ban
- **AND** no dropped request is counted
- **AND** if `bouncerRemediationHeadersCustomName` is `X-Remediation` the response header value is `a=error,r=client-body-read`

### Requirement: Captcha verdict without a published client is a ban
When the remediation kind is captcha and the loaded captcha binding is empty or not valid, the bouncer SHALL remediate as a ban. It MUST NOT construct a fallback local captcha client on the request path or in `bouncer.New`. A bounce-only middleware MUST NOT build a captcha client from leftover `captcha*` owner-read keys.

#### Scenario: Unpublished captcha bans
- **WHEN** the bouncer subscribed to captcha, the loaded captcha value is empty, and the verdict is captcha
- **THEN** the response is a ban
- **AND** no captcha challenge page is served

#### Scenario: Bounce-only leftover keys are not a client
- **WHEN** `captchaEnabled` is false, `captchaProvider` is set on this router, and no captcha client is published
- **THEN** `bouncer.New` does not construct a captcha client from those keys
- **AND** a captcha verdict remediates as a ban

### Requirement: Remediation header is not stored on the shared captcha client
The remediation header name SHALL stay on the Bouncer (`bouncerRemediationHeadersCustomName`). Challenge page, solved redirect, and captcha-kind responses SHALL write this router's header. The published `captcha.Client` MUST NOT store a remediation header copied from the owner. The bouncer SHALL pass the already-formatted challenge-page value and solved value into captcha, which writes them unchanged: the first on the challenge page, the second (`a=captcha,r=solved`, plus the leg members when they are on) on the Pass 302 and the Check-true form POST. Captcha MUST NOT import plugin origins or the closed reason table.

#### Scenario: Subscriber uses its own header name
- **WHEN** the owner sets `bouncerRemediationHeadersCustomName` to `X-Owner` and a subscriber of that captcha name sets `X-Route`
- **AND** the subscriber serves a captcha challenge
- **THEN** the response header name is `X-Route`
- **AND** it is not `X-Owner`

### Requirement: Unsubscribed captcha kind warns then bans
When the remediation kind is captcha and this bouncer did not subscribe to captcha, the bouncer SHALL emit WARN `crowdsec bouncer captcha unsubscribed` with attributes `leg` equal to `captcha` and `instanceName` (empty when unsubscribed) on every remediating request that reaches that path, then remediate as a ban. It MUST NOT emit an `ip` attribute on that WARN. It MUST NOT reconstruct the client address; identity stays `pkg/ip.GetRemoteIP` on `clientRequest`. It MUST NOT emit this WARN when the bouncer subscribed to captcha, including when the loaded captcha binding is empty or not valid. This WARN SHALL apply to every captcha-kind remediation that reaches the remediating handler (LAPI captcha kind, action-rule captcha, and the captcha failure action of the LAPI, AppSec, and ModSec legs). The rate-limit leg's captcha answers (a `captcha` bucket and the rate-limit failure action `captcha`) MUST NOT emit it; they log as `core_plugin_ratelimit_buckets` "Rate-limit captcha downgrades log on transitions" says.

#### Scenario: Bounce-only captcha kind warns then bans
- **WHEN** the bouncer did not subscribe to captcha
- **AND** the remediation kind is captcha
- **THEN** the response is a ban
- **AND** the log contains WARN `crowdsec bouncer captcha unsubscribed` with `leg` `captcha` and empty `instanceName`
- **AND** that record MUST NOT include `ip`

#### Scenario: Action-rule captcha on an unsubscribed router warns then bans
- **WHEN** the bouncer did not subscribe to captcha
- **AND** a matching action rule has `action: [captcha]` (or `[captcha, bypass]`)
- **AND** no leg banned
- **THEN** the response is a ban
- **AND** the log contains WARN `crowdsec bouncer captcha unsubscribed`

#### Scenario: Two remediating requests warn twice
- **WHEN** the bouncer did not subscribe to captcha
- **AND** two requests receive captcha kind
- **THEN** WARN `crowdsec bouncer captcha unsubscribed` is emitted twice

#### Scenario: Subscribed unpublished does not emit this warn
- **WHEN** the bouncer subscribed to captcha
- **AND** the loaded captcha value is empty
- **AND** the verdict is captcha
- **THEN** the response is a ban
- **AND** the log MUST NOT contain `crowdsec bouncer captcha unsubscribed`

#### Scenario: Rate-limit captcha answer on an unsubscribed router does not warn
- **WHEN** the bouncer did not subscribe to captcha
- **AND** a rate-limit bucket with `action: captcha` answers a request
- **THEN** the response is the `ratelimit` answer for that bucket
- **AND** the log MUST NOT contain `crowdsec bouncer captcha unsubscribed`

### Requirement: Ban page sets Cache-Control
When the bouncer writes the operator ban page, the response SHALL set `Cache-Control` to `no-cache, no-store`. It MUST set that header before `WriteHeader`. HEAD and empty-body (nil template) bans SHALL carry the same header.

#### Scenario: GET ban includes Cache-Control
- **WHEN** `handleBanServeHTTP` writes a GET ban
- **THEN** `Cache-Control` is `no-cache, no-store`

#### Scenario: HEAD ban includes Cache-Control
- **WHEN** `handleBanServeHTTP` writes a HEAD ban
- **THEN** `Cache-Control` is `no-cache, no-store`
- **AND** the body is empty

#### Scenario: Nil template ban includes Cache-Control
- **WHEN** `handleBanServeHTTP` writes a ban and the ban template is nil
- **THEN** `Cache-Control` is `no-cache, no-store`

### Requirement: Bans carry no Retry-After
The bouncer MUST NOT add `Retry-After` to a ban it writes (`handleBanServeHTTP`, `handleBanStatusServeHTTP`), whatever the status code, 429 included, and whatever decided the ban: a LAPI decision in any mode and scope, an AppSec ban verdict (including `http_status` 429 from AppSec `RateLimit()`), a failure or backoff action, an action rule, or a captcha served as a ban. The plugin MUST NOT derive a retry time from a decision's `duration`.

The plugin sends `Retry-After` only when its source gives a retry time: a rate-limit bucket's `ratelimit` answer carries the counter's next admit (`core_plugin_ratelimit_buckets`), and `answerRateLimit` sets it before it calls `handleBanStatusServeHTTP`. A response relayed from AppSec (`user_headers`) or from the ModSecurity sidecar keeps the headers that source sent, `Retry-After` included.

This is a design decision. Sending the time left on a LAPI ban was evaluated and not adopted: fork PR https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pull/229, upstream PRs https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/439 and https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/443, upstream issue https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/444. The reasons:
- A decision's time left is not a retry time. It is too short when another decision outlives the one served: the lookup keeps one decision per request, and an Ip ban hides a longer Range or header-scope ban. It is too long when a decision is deleted early (`cscli decisions delete`), so a client that honours it stays away after an unban.
- It tells an attacker exactly when the ban ends.
- RFC 6585 makes `Retry-After` optional on 429.
- It needs the decision end carried through the store (memory slot, Redis value, lookup signatures) for a header that only routers answering bans with 429 would send.

A change that sends `Retry-After` on a ban needs a source that gives a real retry time, not a decision end.

#### Scenario: LAPI ban answered 429 has no Retry-After
- **WHEN** `bouncerRemediationStatusCode` is 429
- **AND** a stored Ip ban with an hour left matches the client
- **THEN** the response is 429
- **AND** it has no `Retry-After` header, on GET and on HEAD

#### Scenario: AppSec rate-limit ban has no Retry-After
- **WHEN** AppSec answers `{"action":"ban","http_status":429}`
- **THEN** the response is 429 with the operator ban page
- **AND** it has no `Retry-After` header

#### Scenario: A rate-limit answer keeps its Retry-After
- **WHEN** a `ratelimit` bucket answers a request over its limit with `rateLimitResponseHeaders` true
- **THEN** the response carries `Retry-After` with the counter's next admit (`core_plugin_ratelimit_buckets`)

### Requirement: Action rules fold every matching row

The bouncer SHALL expose one public Config list `bouncerActionRules`. Default empty (omit or empty list) SHALL match nothing (setting off). Each row SHALL have `name`, `action`, and the same request predicates as dest `httprule.Rule` (`method`, `path`, `host`, `headers`, `cookies`). An omitted predicate, or `path` / `host` / `method` empty after trim, or an empty `headers` / `cookies` map, SHALL mean any for that predicate. Set predicates on one row SHALL all match (AND).

`name` SHALL be required, unique in the list, and MUST NOT contain `:`. `action` SHALL be a required non-empty array of tokens `bypass`, `bypassLapi`, `bypassAppsec`, `bypassModsec`, `bypassCaptcha`, `bypassRateLimit`, `ban`, `captcha`. Order in the array SHALL NOT matter. `bypass` SHALL skip LAPI, AppSec, and ModSec. `bypass` SHALL NOT skip the rate limit. Duplicates, unknown tokens, an empty array, or an omitted action SHALL fail `New`. `ban` MUST be the only token in that array; `ban` combined with `captcha` or any skip SHALL fail `New`. `captcha` combined with `bypassCaptcha` in one array SHALL fail `New`. The action array is not a match predicate.

All matching rows SHALL contribute. This is not first-match-wins. List order SHALL pick the origin name only when two rows share the same winning remediation (first matching `ban`, else first matching `captcha`).

After a `GetRemoteIP` error (HTTP 502, not a ban), `IncProcessed`, and the trusted-IP skip, ServeHTTP SHALL collect every matching row. Trusted clients MUST NOT hit these rules. A `GetRemoteIP` error MUST NOT be saved by a matching skip.

- Any matching `ban` SHALL remediate immediately as ban. LAPI, the rate limit, AppSec, and ModSec MUST NOT run. Metrics origin SHALL be `plugin:rules:<name>` where `<name>` is the first matching ban row. `remediation=ban`. A skip on another matching row MUST NOT weaken this ban. Closed remediation-header reason SHALL be `rules` when that header is configured.
- Else fold every match: `bypass` or `bypassLapi` SHALL skip LAPI; `bypass` or `bypassAppsec` SHALL skip AppSec; `bypass` or `bypassModsec` SHALL skip ModSec; `bypassRateLimit` SHALL skip the rate limit; any `captcha` token SHALL set a captcha flag. Skips SHALL add; they MUST NOT cancel each other or a captcha flag. Any `bypassCaptcha` token SHALL set a captcha-bypass flag, and that flag SHALL clear the captcha flag (requirement "bypassCaptcha lets a request through where a captcha would be served"). `bypassCaptcha` skips no leg. Two exceptions drop a skip: a row with a `path` predicate skips nothing (LAPI, AppSec, ModSec, or the rate limit) on a path with more than one reading (requirement "Action-rule skips need a single-reading path"), and no row skips AppSec under `/crowdsec-internal/challenge/` (`core_plugin_appsec_bot-detection`, "Action rules cannot skip AppSec on the challenge prefix").
- A LAPI skip SHALL skip `LookupRemediation`, `LiveLookup`, missing-subscribed-LAPI failure action, and stream/alone unhealthy failure action.
- An AppSec skip SHALL skip AppSec `Query` and the AppSec body buffer on that path.
- A ModSec skip SHALL skip sidecar inspect, body buffer, the admission gate, and the missing-subscribed-ModSec failure action.
- A rate-limit skip SHALL skip every bucket: no bucket is charged, none can deny, and the rate-limit failure action does not apply.
- `captcha` MUST NOT return immediately. Legs that were not skipped SHALL still run. An active LAPI ban, or a fail-closed ban from that leg (lookup error, stream/alone unhealthy, failure action `ban`), SHALL prevail over the captcha rule and SHALL keep that leg's origin, not `plugin:rules:`. An AppSec `ban` verdict, or an AppSec failure-action `ban`, SHALL prevail over the captcha rule and SHALL keep origin `appsec` / `plugin:appsec_failure`. Those drops SHALL log WARN `warnCaptchaSuperseded` with attributes `name` (the first matching captcha row that lost) and dest `ip`. The plugin MUST NOT log attr `header` for this WARN.
- An AppSec `challenge` with non-empty body is not a ban and MUST NOT override the captcha rule (MUST NOT relay; apply the plugin gate). An AppSec `challenge` with empty `UserBodyContent` SHALL stay dest fail-closed ban (`a=ban,r=appsec-challenge-empty`, origin `appsec`) and therefore SHALL prevail over the captcha rule like `ban`. Empty-challenge dest when no captcha rule matched MUST NOT change.
- A CrowdSec captcha decision SHALL be unchanged: the rule MUST NOT replace that outcome, the metrics origin SHALL stay the CrowdSec origin, and AppSec for that decision SHALL stay after a valid captcha gate cookie, not before the challenge page.
- If no leg banned and a captcha rule matched, ServeHTTP SHALL serve the existing captcha gate. Origin `plugin:rules:<name>` of the first matching captcha row, `remediation=captcha`, only when that rule is what is applied. A valid gate cookie SHALL still pass. After the cookie is valid, AppSec SHALL still run unless a matching `bypass` or `bypassAppsec` skipped it.
- When a captcha rule matched and AppSec was not skipped, AppSec Query SHALL run before serving the plugin captcha gate so an AppSec ban can stop an unsolved visitor.
- The only way for a captcha rule to avoid a LAPI ban is a matching `bypass` or `bypassLapi` (same row or another matching row). The only way to avoid an AppSec ban is a matching `bypass` or `bypassAppsec`. The only way to avoid a ModSec copied block is a matching `bypass` or `bypassModsec`.
- Captcha with no usable captcha client MUST NOT fail `New`. It SHALL downgrade to a ban at request time with dest WARN `crowdsec bouncer captcha unsubscribed`. That drop's origin SHALL still be `plugin:rules:<name>`, `remediation=ban`.
- Skips MUST NOT increment `dropped`. `recordProcessed` SHALL still run.
- These rules MUST NOT enter LAPI ownership keys or AppSec identity keys.
- The plugin MUST NOT compile rules on the request path. `ValidateParams` SHALL compile and discard; `bouncer.New` SHALL compile again to store.
- A WebSocket handshake GET SHALL be inspected like any other GET.

Path SHALL be Go RE2, unanchored `MatchString` against `req.URL.Path` (percent-decoded, not slash-normalized, not the query). The plugin MUST NOT insert `^` or `$`. The plugin MUST NOT rebuild path from `RequestURI`, `EscapedPath`, or AppSec forwarded URI. Host SHALL NOT be part of the path match. A Host header rule SHALL read `req.Header`.

Host SHALL be optional Go RE2, unanchored `MatchString` against the hostname of `req.Host`. When `net.SplitHostPort(req.Host)` succeeds, the match text SHALL be that host (`example.com:443` → `example.com`, `[::1]:443` → `::1`). When it fails, the match text SHALL be `req.Host` unchanged. The plugin MUST NOT insert `^` or `$`. The plugin MUST NOT read the Host header map. The plugin MUST NOT include scheme, port, or path in the match text. Omit or empty after trim SHALL match any host. There is no leading `!` negation on host. A host-only rule SHALL be valid.

Method SHALL be Go RE2, unanchored `MatchString` against `req.Method`. The plugin MUST NOT insert `^` or `$`, MUST NOT lowercase the method, and MUST NOT force `(?i)`. Omit or empty after trim SHALL match any method. Go RE2 only (no lookahead).

On `method`, `path`, `host`, and each `headers` and `cookies` pattern, an optional single leading `!` outside the pattern, stripped before compile, SHALL negate the match (`!POST`, `!^/public/`). `!` with an empty pattern and `!!` SHALL fail `New`.

A missing header or cookie SHALL be matched as one empty value, with or without `!`. An empty pattern is the exception: it SHALL match only when the name is present. When a name has several values, a negated pattern SHALL match only when no value matches the expression. At construct, each `headers` or `cookies` pattern without `!`, other than `^$`, that matches the empty string SHALL log WARN `crowdsec bouncer rule matches a missing value` with attributes `setting`, `name`, `predicate`, `key`, and `pattern`.

Headers SHALL treat names case-insensitively via `textproto.CanonicalMIMEHeaderKey`. Several names SHALL be AND. An empty pattern SHALL mean that header is present with any value. A non-empty pattern SHALL be RE2 against each value of `req.Header[canonical]`; one matching value SHALL be enough.

Cookies SHALL use the same predicate shape as headers against that cookie's value. Cookie names SHALL be case-sensitive. The plugin MUST NOT parse the Cookie header for a list that has no cookie predicate. When that list has a cookie predicate, ServeHTTP SHALL parse Cookie once per request for that list.

#### Scenario: Empty list still looks up
- **WHEN** `bouncerActionRules` is omitted or empty
- **AND** the bouncer subscribed to LAPI
- **THEN** ServeHTTP still consults `LookupRemediation` or `LiveLookup`

#### Scenario: Bypass LAPI path skips stream store and unhealthy failure
- **WHEN** `bouncerActionRules` contains `{name: healthz, path: "^/healthz$", action: [bypassLapi]}`
- **AND** `req.URL.Path` is `/healthz`
- **AND** `lapiMode` is stream or alone
- **THEN** ServeHTTP does not call `LookupRemediation`
- **AND** it does not apply a store hit
- **AND** it does not take stream-unhealthy failure action

#### Scenario: Bypass AppSec path skips Query on the pass path
- **WHEN** `bouncerActionRules` contains `{name: healthz, path: "^/healthz$", action: [bypassAppsec]}`
- **AND** `req.URL.Path` is `/healthz`
- **AND** the bouncer subscribed to AppSec
- **AND** the request reaches the pass path
- **THEN** ServeHTTP does not call AppSec `Query`
- **AND** it does not buffer the body for AppSec
- **AND** it calls `next`

#### Scenario: Bypass does not skip the other leg
- **WHEN** a matching row is `{action: [bypassLapi]}` and no matching row skips AppSec
- **AND** the bouncer subscribed to AppSec
- **AND** the request reaches the pass path
- **THEN** AppSec `Query` still runs

#### Scenario: All matching rows contribute skips
- **WHEN** `bouncerActionRules` contains `{name: a, path: "^/ab", action: [bypassLapi]}` then `{name: b, path: "^/ab", action: [bypassAppsec]}`
- **AND** `req.URL.Path` is `/ab`
- **THEN** ServeHTTP skips LAPI and skips AppSec
- **AND** matching does not stop at the first row

#### Scenario: Ban wins immediately over a matching skip
- **WHEN** `bouncerActionRules` contains `{name: skip, path: "^/x$", action: [bypass]}` then `{name: deny, path: "^/x$", action: [ban]}`
- **AND** `req.URL.Path` is `/x`
- **THEN** the response is the ban page
- **AND** origin is `plugin:rules:deny`
- **AND** ServeHTTP does not consult LAPI, AppSec, or ModSec

#### Scenario: First matching ban name wins
- **WHEN** `bouncerActionRules` contains `{name: first, path: "^/x$", action: [ban]}` then `{name: second, path: "^/x$", action: [ban]}`
- **AND** `req.URL.Path` is `/x`
- **THEN** origin is `plugin:rules:first`

#### Scenario: Captcha plus bypass skips both legs then captchas
- **WHEN** `bouncerActionRules` contains `{name: challenge-health, path: "^/healthz$", action: [captcha, bypass]}`
- **AND** `req.URL.Path` is `/healthz`
- **AND** the captcha gate cookie is absent or invalid
- **THEN** ServeHTTP does not consult LAPI or AppSec
- **AND** the response is the captcha challenge
- **AND** origin is `plugin:rules:challenge-health`
- **AND** `remediation=captcha`

#### Scenario: Captcha alone still allows a LAPI ban
- **WHEN** `bouncerActionRules` contains `{name: c, headers: {X-Crowdsec-Decision: "^c$"}, action: [captcha]}`
- **AND** the request has `X-Crowdsec-Decision: c`
- **AND** stream lookup is ban for that client
- **THEN** the response is the ban page
- **AND** origin is the LAPI origin, not `plugin:rules:`
- **AND** the log includes WARN `warnCaptchaSuperseded` with `name` `c`

#### Scenario: Captcha plus bypassLapi still allows an AppSec ban
- **WHEN** `bouncerActionRules` contains `{name: c, path: "^/x$", action: [captcha, bypassLapi]}`
- **AND** `req.URL.Path` is `/x`
- **AND** AppSec returns `action: ban`
- **THEN** the response is the ban page
- **AND** origin is `appsec`
- **AND** the log includes WARN `warnCaptchaSuperseded` with `name` `c`

#### Scenario: Non-empty AppSec challenge does not override captcha rule
- **WHEN** a captcha rule matched and AppSec was not skipped
- **AND** AppSec returns `action: challenge` with non-empty body
- **AND** the captcha gate cookie is absent or invalid
- **THEN** the response is the plugin captcha challenge
- **AND** origin is `plugin:rules:<name>` of the first matching captcha row
- **AND** ServeHTTP does not relay the AppSec envelope

#### Scenario: Empty AppSec challenge body still bans over captcha rule
- **WHEN** a captcha rule matched and AppSec was not skipped
- **AND** AppSec returns `action: challenge` with empty body
- **THEN** the response is the ban page
- **AND** origin is `appsec`

#### Scenario: AppSec Query runs before the plugin captcha gate
- **WHEN** a captcha rule matched and AppSec was not skipped
- **AND** the captcha gate cookie is absent or invalid
- **THEN** ServeHTTP calls AppSec `Query` before serving the plugin captcha page

#### Scenario: Unanchored path matches a substring
- **WHEN** `bouncerActionRules` contains `{name: health, path: "health", action: [bypassLapi]}`
- **AND** `req.URL.Path` is `/unhealthy`
- **THEN** the LAPI leg is skipped

#### Scenario: Header match is each value unanchored
- **WHEN** `bouncerActionRules` contains `{name: decision-ban, headers: {X-Crowdsec-Decision: "^b$"}, action: [ban]}`
- **AND** the request has `X-Crowdsec-Decision: b`
- **THEN** the response is the ban page
- **AND** origin is `plugin:rules:decision-ban`

#### Scenario: Negated header matches other values and a missing header
- **WHEN** `bouncerActionRules` contains `{name: geo, headers: {X-Country: "!^(ES|PT)$"}, action: [ban]}`
- **THEN** a request with `X-Country: CN` gets the ban page
- **AND** a request without `X-Country` gets the ban page
- **AND** a request with `X-Country: ES` does not match the rule

#### Scenario: Negated header with an empty alternative
- **WHEN** `bouncerActionRules` contains `{name: geo, headers: {X-Country: "!^(ES|PT|)$"}, action: [ban]}`
- **THEN** a request without `X-Country` does not match the rule

#### Scenario: Bare b pattern is not exact
- **WHEN** `bouncerActionRules` contains `{name: loose, headers: {X-Crowdsec-Decision: "b"}, action: [ban]}`
- **AND** the request has `X-Crowdsec-Decision: abc`
- **THEN** the response is the ban page

#### Scenario: Trusted IP still skips the whole plugin
- **WHEN** the client address is in `bouncerClientTrustedIPs`
- **AND** an action rule would match
- **THEN** the request reaches the next handler
- **AND** ServeHTTP does not apply action rules

#### Scenario: GetRemoteIP failure is not saved by a skip
- **WHEN** GetRemoteIP returns an error
- **AND** an action rule would match with `action: [bypass]`
- **THEN** the response status is 502
- **AND** usage-metrics `dropped` is not incremented

#### Scenario: Skip does not increment dropped
- **WHEN** a matching row is `{action: [bypass]}` and no ban or captcha matched
- **THEN** ServeHTTP calls `next`
- **AND** usage-metrics `dropped` is not incremented for that skip
- **AND** `processed` is incremented

#### Scenario: Unusable captcha client on a captcha rule bans with rules origin
- **WHEN** a captcha rule matched, no leg banned, and this bouncer did not subscribe to captcha
- **THEN** the response is a ban
- **AND** origin is `plugin:rules:<name>` of that captcha row
- **AND** `remediation=ban`
- **AND** the log contains WARN `crowdsec bouncer captcha unsubscribed`

#### Scenario: Valid gate cookie still passes a captcha rule
- **WHEN** a captcha rule matched, no leg banned, and `Check` is true for that request and client address
- **AND** the request is not a captcha-form POST
- **THEN** the request reaches the next handler
- **AND** AppSec still runs unless a matching skip skipped it

#### Scenario: bypassRateLimit skips only the rate limit
- **WHEN** a matching row is `{path: "^/health$", action: [bypassRateLimit]}`
- **AND** a catch-all bucket is over its limit for this client
- **THEN** the request is not denied by the rate limit
- **AND** LAPI and AppSec still run for that request

#### Scenario: bypass does not skip the rate limit
- **WHEN** a matching row is `{path: "^/api/", action: [bypass]}`
- **AND** a catch-all bucket is over its limit for this client
- **THEN** the rate limit denies the request

#### Scenario: Ban mixed with bypassRateLimit fails New
- **WHEN** a row has `action: [ban, bypassRateLimit]`
- **THEN** `New` fails with `action: ban must be alone`

### Requirement: Action-rule skips need a single-reading path
A matching action row that has a `path` predicate SHALL contribute its `bypass`, `bypassLapi`, `bypassAppsec`, `bypassModsec`, and `bypassRateLimit` skips only when the request path has a single reading. The path has a single reading when `req.URL.EscapedPath()` equals `req.URL.Path` (the client percent-encoded nothing), every byte is one of `A-Z a-z 0-9 - . _ ~ ! $ & ' ( ) + , = : @ /`, `path.Clean` (keeping a trailing slash) leaves it unchanged, and no segment is only dots. Otherwise that row's skips SHALL be ignored for the request, because its regex read one path and the backend may serve another (a Java servlet backend reads `/healthz/..;/admin` as `/admin`; an IIS backend reads `\` as `/`). That row's `captcha` token SHALL still apply. A row without a `path` predicate SHALL keep its skips. `ban` rows SHALL be unchanged. `ActionMatch.AmbiguousPathName` SHALL name the first row whose skips were ignored, and ServeHTTP SHALL log TRACE `foldActionRules` with attr `ambiguousPathRule`. Anchoring the regex does not prevent this; the check is on the request path, not on the pattern. Upstream: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/413 (single-reading rule of `crowdsecAppsecExcludedLocations`).

#### Scenario: Java path-parameter traversal does not skip AppSec
- **WHEN** `bouncerActionRules` contains `{name: healthz, path: "^/healthz(/|$)", action: [bypassAppsec]}`
- **AND** the request path is `/healthz/..;/admin` (or `/healthz/%2E%2E;/admin`, `/healthz/..%5Cadmin`, `/healthz%2Fadmin`, `/healthz/%252e%252e/admin`)
- **THEN** AppSec `Query` runs for that request

#### Scenario: Plain subpath still skips
- **WHEN** `bouncerActionRules` contains `{name: healthz, path: "^/healthz(/|$)", action: [bypassAppsec]}`
- **AND** the request path is `/healthz/live`
- **THEN** the AppSec leg is skipped

#### Scenario: Captcha token survives an ambiguous path
- **WHEN** a matching row is `{path: "^/healthz/", action: [captcha, bypassLapi]}`
- **AND** the request path is `/healthz/..;/admin`
- **THEN** the captcha rule applies
- **AND** the LAPI leg is not skipped

#### Scenario: Rule without a path predicate keeps its skip
- **WHEN** a matching row is `{host: "^internal\.example$", action: [bypassLapi]}`
- **AND** the request path is `/healthz/..;/admin`
- **THEN** the LAPI leg is skipped

#### Scenario: Bypass ModSec path skips sidecar
- **WHEN** `bouncerActionRules` contains `{name: healthz, path: "^/healthz$", action: [bypassModsec]}`
- **AND** `req.URL.Path` is `/healthz`
- **AND** the bouncer subscribed to ModSec
- **AND** the query string would otherwise trip CRS
- **THEN** ServeHTTP does not call the sidecar
- **AND** it does not buffer the body for ModSec

#### Scenario: Bypass skips ModSec as well
- **WHEN** a matching row is `{action: [bypass]}`
- **AND** the bouncer subscribed to LAPI, AppSec, and ModSec
- **THEN** ServeHTTP skips LAPI, AppSec, and ModSec

### Requirement: Request target validation belongs to Traefik
`ServeHTTP` MUST NOT reject a request because of the form of its request target. An opaque target (`scheme:rest` with no slash after the colon, `URL.Opaque` in Go) is none of the four forms of RFC 9112 section 3.2, and current Traefik versions answer it 400 at the entry point, before any middleware. Decision (2026-12-27): the plugin does not repeat that check, because it would never run there. The WAF legs SHALL use the origin-form request URI (`core_plugin_clientrequest_inbound-request`), which leaves the opaque part out.

#### Scenario: Opaque target on a Traefik that lets it through
- **WHEN** a request whose URL has an opaque part reaches `ServeHTTP`
- **THEN** the checks run as for any other request
- **AND** each WAF leg calls its configured host with the path `/` and the query

### Requirement: ServeHTTP runs ModSec after AppSec and captcha write
When the bouncer subscribed to ModSec and no earlier writer returned, ServeHTTP SHALL run ModSec inspect after LAPI and AppSec and after an existing captcha-flag write (unsolved captcha still short-circuits before ModSec). A valid captcha gate cookie SHALL fall through to ModSec then `next`. Trusted clients SHALL skip LAPI, AppSec, and ModSec. Action-rule ban SHALL return before any WAF. AppSec FailureAction ban on an admitted miss SHALL return before ModSec. AppSec gate skip SHALL NOT return: ServeHTTP SHALL continue to ModSec when subscribed. A ModSec copied block, HTTP 413, or a ModSec failure action `ban` (or an unsolved `captcha`) SHALL return before `next`. A ModSec gate skip SHALL NOT return and SHALL NOT apply the ModSec failure action: ServeHTTP SHALL continue to `next`.

#### Scenario: CRS runs after AppSec allow
- **WHEN** the bouncer subscribed to AppSec and ModSec
- **AND** AppSec returns allow
- **AND** no captcha flag wrote
- **THEN** ModSec inspect runs before `next`

#### Scenario: Unsolved captcha does not call ModSec
- **WHEN** a captcha rule matched and the gate cookie is absent
- **AND** no leg banned
- **THEN** the response is the captcha challenge
- **AND** ModSec inspect does not run

#### Scenario: AppSec gate skip continues to ModSec
- **WHEN** the AppSec Gate denies Allow
- **AND** the bouncer subscribed to ModSec
- **THEN** AppSec is not called
- **AND** ModSec inspect still runs

#### Scenario: ModSec gate skip continues to next
- **WHEN** the ModSec Gate denies admission
- **AND** `bouncerModsecFailureAction` is `ban`
- **THEN** the sidecar is not called
- **AND** the request reaches `next`, with verdict header `a=pass` when a header name is set

### Requirement: bypassCaptcha lets a request through where a captcha would be served
`bouncerActionRules` SHALL accept the action token `bypassCaptcha`. It is for requests that cannot solve a captcha, such as machine-to-machine API calls. When at least one matching row carries it, ServeHTTP MUST NOT serve this router's captcha gate for that request: wherever the gate would have written a challenge, a solved-form redirect, or a captcha downgrade ban, nothing is written and the request continues to the next leg, then to `next`. `ActionMatch.BypassCaptchaName` SHALL name the first matching row with the token; empty SHALL mean none.

`bypassCaptcha` skips no leg. The LAPI lookup and the AppSec `Query` SHALL still run, so a ban still bans.

The captcha sources that continue instead of writing SHALL be:

- a LAPI decision whose applied kind is captcha (cache lookup and live lookup);
- the LAPI failure action `captcha` (missing subscribed client, live lookup error, unhealthy stream);
- the LAPI backoff action `captcha` (live/none gate skip);
- an AppSec `captcha` verdict;
- the AppSec failure action `captcha` (missing client, or a query failure);
- the AppSec backoff action `captcha` (gate skip);
- the ModSec failure action `captcha` (missing client, or no sidecar verdict);
- the ModSec backoff action `captcha` (gate skip);
- the rate-limit failure action `captcha` (counter error);
- a captcha challenge-form POST that AppSec let through;
- a captcha challenge-form POST that the rate-limit step hands to the captcha gate.

A bypassed captcha MUST NOT increment `dropped`, MUST NOT write a captcha value in the remediation header, and MUST NOT log WARN `crowdsec bouncer captcha unsubscribed`. It SHALL log TRACE `bypassCaptcha` with attrs `ip` and `name` (the rule). The bypass SHALL apply before the captcha downgrade: on a router with no usable captcha client the request also continues, it is not banned.

When a captcha-bypass flag is set, `ActionMatch.CaptchaName` SHALL be empty even when another matching row carries `captcha`. No captcha rule applies to that request, and WARN `warnCaptchaSuperseded` MUST NOT be logged for it.

A rate-limit bucket with `action: captcha` is the one exception: on a request a `bypassCaptcha` row matches, that bucket SHALL answer as a `ratelimit` bucket (`rateLimitStatusCode`, `Retry-After`, `a=ban,r=ratelimit,b=<bucket>`) instead of letting the request through, so a rate limit does not become unlimited (`core_plugin_ratelimit_buckets`).

Everything that is not this router's captcha gate SHALL be unchanged: a `ban` row; a LAPI ban; a fail-closed ban from the LAPI leg (failure action or backoff action `ban`); an AppSec `ban` verdict, failure-action `ban`, or backoff-action `ban`; a ModSec failure-action or backoff-action `ban`; an AppSec `challenge` (relayed when it carries a page, `a=ban,r=appsec-challenge-empty` when it does not, although its relayed header value has `a=captcha`); and any other AppSec action.

A row with a `path` predicate SHALL apply `bypassCaptcha` on every request its regex matches. The single-reading path requirement ("Action-rule skips need a single-reading path") covers `bypass`, `bypassLapi`, `bypassAppsec`, `bypassModsec`, and `bypassRateLimit` only. On a path with more than one reading, a row `{action: [bypassCaptcha, bypassLapi]}` SHALL still bypass the captcha and SHALL NOT skip LAPI. The operator relies on Traefik for the path: Traefik resolves `.` and `..` segments and decodes `%2e` before the plugin runs, and by default does not reject `%2F`, `%5C`, `%3B`, or double encoding (`knowledge/research/ext_traefik_entrypoints_request-path/`).

#### Scenario: LAPI captcha decision continues
- **WHEN** `bouncerActionRules` contains `{name: api, path: "^/api/", action: [bypassCaptcha]}`
- **AND** the request path is `/api/items` and the client has an active LAPI `captcha` decision
- **THEN** no captcha page is written and the remediation header, when a name is set, is `a=pass` with `l=block`
- **AND** the AppSec leg runs, then `next`

#### Scenario: LAPI ban still bans
- **WHEN** the same rule matches and the client has an active LAPI `ban` decision
- **THEN** ServeHTTP remediates as ban

#### Scenario: AppSec captcha verdict continues
- **WHEN** the same rule matches and AppSec answers `captcha`
- **THEN** no captcha page is written
- **AND** `next` is called

#### Scenario: AppSec ban verdict still bans
- **WHEN** the same rule matches and AppSec answers `ban`
- **THEN** ServeHTTP remediates as ban with origin `appsec`

#### Scenario: AppSec challenge is still relayed
- **WHEN** the same rule matches and AppSec answers `challenge` with a non-empty body
- **THEN** the challenge page is relayed

#### Scenario: Failure action captcha continues
- **WHEN** the same rule matches, the LAPI failure action is `captcha`, and no LAPI client is published
- **THEN** no captcha page is written
- **AND** the AppSec leg runs, then `next`

#### Scenario: Backoff action captcha continues
- **WHEN** the same rule matches, the LAPI gate is backing off, and `bouncerLapiBackOffAction` is `captcha`
- **THEN** no captcha page is written
- **AND** the AppSec leg runs, then `next`

#### Scenario: Backoff action ban still bans
- **WHEN** the same rule matches, the LAPI gate is backing off, and `bouncerLapiBackOffAction` is `ban`
- **THEN** ServeHTTP remediates as ban with `a=ban,r=lapi-backoff`

#### Scenario: Router without a usable captcha is not banned
- **WHEN** the same rule matches, the client has an active LAPI `captcha` decision, and this router did not subscribe to a captcha
- **THEN** the request is not banned
- **AND** WARN `crowdsec bouncer captcha unsubscribed` is not logged

#### Scenario: bypassCaptcha wins over a captcha rule
- **WHEN** `bouncerActionRules` contains `{name: gate, host: "^shop\.example$", action: [captcha]}` and `{name: api, path: "^/api/", action: [bypassCaptcha]}`
- **AND** both rows match the request
- **THEN** `ActionMatch.CaptchaName` is empty and `ActionMatch.BypassCaptchaName` is `api`
- **AND** no captcha page is written

#### Scenario: Captcha bucket answers as a rate limit
- **WHEN** the rule `{name: api, path: "^/api/", action: [bypassCaptcha]}` matches
- **AND** a rate-limit bucket `per-ip-soft` with `action: captcha` is over its limit for the client
- **THEN** the response is `rateLimitStatusCode` with `a=ban,r=ratelimit,b=per-ip-soft`
- **AND** `next` is not called

#### Scenario: Request outside the rule still gets the captcha
- **WHEN** the rule is `{name: api, path: "^/api/", action: [bypassCaptcha]}` and the request path is `/catalog`
- **AND** the client has an active LAPI `captcha` decision
- **THEN** the captcha gate is served

#### Scenario: Ambiguous path still bypasses the captcha
- **WHEN** a matching row is `{name: api, path: "^/api/", action: [bypassCaptcha, bypassLapi]}`
- **AND** the request path is `/api/..;/admin`
- **THEN** `ActionMatch.BypassCaptchaName` is `api`
- **AND** the LAPI leg is not skipped
- **AND** `ActionMatch.AmbiguousPathName` is `api`

### Requirement: The rate limit runs between the LAPI step and the AppSec step
When the router subscribes to a rate-limit instance (`bouncerEnabled` and a `rateLimitInstanceName`, filled with the Traefik name on an owner), ServeHTTP SHALL run the rate-limit step after the LAPI step and before the AppSec step. Requests that never reach it SHALL NOT be charged to any bucket: a `GetRemoteIP` error, a trusted client, a disabled bouncer, a matching action-rule `ban`, and a request the LAPI step answered (a CrowdSec ban, an unsolved CrowdSec captcha, a LAPI fail-closed ban or captcha). A request the LAPI step let through (no decision, a valid captcha gate cookie, a LAPI skip, failure action `passthrough`) SHALL reach the rate-limit step. The action-rule captcha gate and the AppSec query SHALL run after the rate-limit step, so a request a bucket answered never reaches AppSec. When the router does not subscribe to a rate-limit instance, the request path SHALL be unchanged.

The rate-limit step SHALL NOT increment `processed` a second time.

#### Scenario: LAPI ban is not charged
- **WHEN** CrowdSec has a ban for the client
- **AND** a catch-all bucket allows 1 request per minute
- **THEN** every request of that client gets the LAPI ban page
- **AND** the bucket counter for that client does not move

#### Scenario: Denied request does not reach AppSec
- **WHEN** a `ratelimit` bucket is over its limit for the client
- **AND** AppSec is enabled on the router
- **THEN** the response is the `ratelimit` answer
- **AND** AppSec is not queried

#### Scenario: Trusted client is not charged
- **WHEN** the client address is in `bouncerClientTrustedIps`
- **THEN** the request reaches the backend and no bucket counter moves

#### Scenario: Action-rule captcha comes after the rate limit
- **WHEN** a `captcha` action rule matches the request and a `ratelimit` bucket is over its limit for the client
- **THEN** the response is the `ratelimit` answer, not the captcha page
- **AND** WARN `warnCaptchaSuperseded` is logged with attribute `name` of that captcha rule

#### Scenario: Owner without bouncerEnabled charges nothing
- **WHEN** a middleware sets `rateLimitEnabled` and leaves `bouncerEnabled` false
- **THEN** it publishes its rate-limit client
- **AND** requests through it reach `next` without being charged

### Requirement: Body read deadline on a WAF leg is a 400, not a ban
When AppSec `Query` or ModSec `Inspect` returns `ErrBodyReadTimeout`, the bouncer SHALL answer HTTP 400 `Bad Request` and MUST NOT call `next`, whatever that leg's failure action says. It SHALL NOT write a ban template or `bouncerRemediationStatusCode`, SHALL NOT count a dropped request, and SHALL NOT record the leg's gate. With `bouncerRemediationHeadersCustomName` set, the header SHALL be `a=error,r=body-read-timeout`.

#### Scenario: Passthrough does not let a stalled AppSec body through
- **WHEN** `bouncerAppsecFailureAction` is `passthrough`
- **AND** a POST without `Content-Length` does not arrive within `appsecBodyReadTimeout`
- **THEN** the response is HTTP 400
- **AND** origin is not called
- **AND** no dropped request is counted

#### Scenario: The deadline is not a ban on either leg
- **WHEN** the AppSec or ModSec body read deadline expires
- **AND** that leg's failure action is `ban` or `captcha`
- **THEN** the response is HTTP 400, not the ban template and not a captcha page
- **AND** if `bouncerRemediationHeadersCustomName` is `X-Remediation` the response header value is `a=error,r=body-read-timeout`

#### Scenario: A bypass rule skips the read
- **WHEN** a matching action rule carries `bypassAppsec` (or `bypassModsec` for ModSec)
- **AND** the request body has no `Content-Length` and never ends
- **THEN** that leg does not read the body and starts no deadline

### Requirement: Body read deadline is logged at WARN once per window per leg
On `ErrBodyReadTimeout` the bouncer SHALL log WARN through `logger.Debounced` with a 5 second window, keyed by the message text, so each leg logs at most one line per window. AppSec SHALL use `AppSec request body not received within appsecBodyReadTimeout; request blocked. Exclude streaming routes with a bouncerActionRules bypassAppsec (or bypass) rule`. ModSec SHALL use the same text with `ModSec`, `modsecBodyReadTimeout`, and `bypassModsec`.

#### Scenario: Two timeouts in one window log once
- **WHEN** two AppSec body reads hit the deadline within 5 seconds
- **THEN** one WARN line with the AppSec message is logged
- **AND** both requests are answered HTTP 400

#### Scenario: The WARN names the request without the query string
- **WHEN** the AppSec body read deadline expires for `POST https://example.com/upload?token=secret`
- **THEN** the WARN carries attrs `ip` (the client address chosen by `pkg/ip.GetRemoteIP`), `method`, `host`, `path` `/upload`, and `timeout` (the leg's body read timeout as a Go duration string, for example `30s`)
- **AND** it does not contain `secret`

### Requirement: A gate skip answers with that leg's backoff action
When the LAPI, AppSec, or ModSec Client reports a gate skip, the router SHALL apply its own `bouncer<Leg>BackOffAction`, resolved in `bouncer.New` like the failure action. `ban` SHALL write the ban template with that leg's RemediationReason. `captcha` SHALL serve the router's captcha gate; with no usable captcha client it SHALL ban (`a=ban,r=captcha-downgrade`). The failure action MUST NOT apply to a skip.

#### Scenario: Two routers on one gate answer differently
- **WHEN** two routers subscribe to the same AppSec instance and its gate is backing off
- **AND** one router sets `bouncerAppsecBackOffAction: ban` and the other omits it
- **THEN** the first router answers `a=ban,r=appsec-backoff`
- **AND** the second router passes the request on

#### Scenario: Captcha backoff without a usable captcha bans
- **WHEN** the ModSec gate is backing off and `bouncerModsecBackOffAction` is `captcha`
- **AND** the router's captcha instance is not published
- **THEN** the response is a ban with `a=ban,r=captcha-downgrade`

### Requirement: A backoff ban outranks a captcha action rule
A backoff-action `ban` on any leg SHALL prevail over a matching `captcha` action rule, as that leg's failure-action `ban` does. It SHALL keep that leg's failure origin, not `plugin:rules:`, and SHALL log WARN `warnCaptchaSuperseded` with attrs `name` and `ip`.

#### Scenario: LAPI backoff ban beats a captcha rule
- **WHEN** a matching row is `{name: gate, action: [captcha]}`
- **AND** the LAPI gate is backing off and `bouncerLapiBackOffAction` is `ban`
- **THEN** the response is a ban with `a=ban,r=lapi-backoff` and origin `plugin:lapi_failure`
- **AND** WARN `warnCaptchaSuperseded` is logged with `name` `gate`

### Requirement: A captcha action rule answers after the checks that can ban
ServeHTTP SHALL serve the captcha gate of a matching `captcha` action rule after the LAPI, rate-limit, and AppSec steps, and before ModSec. It MUST NOT serve it next to the `ban` action rules, before LAPI. The order of each step is owned by "Action rules fold every matching row", "The rate limit runs between the LAPI step and the AppSec step", and "ServeHTTP runs ModSec after AppSec and captcha write"; this requirement records why the captcha rule sits there.

Reasons for this order:

- A ban is a firmer decision than a captcha. A client that LAPI or AppSec bans gets the ban, not a captcha that leads to the same ban once it is solved.
- The rate limit charges a request for the captcha page of a rule, so it bounds how often a client asks for that page. The requests of the captcha page itself that `core_plugin_ratelimit_buckets` exempts stay exempt.
- AppSec inspects the requests of a visitor who has not solved the captcha, unless an earlier step answered them. A posted captcha form that the gate answers for the rate limit (`core_plugin_ratelimit_buckets`) is one of those.

The cost is one AppSec query for each such request that no earlier step answered. A matching `bypass` or `bypassAppsec` avoids it.

ModSec is the exception: it runs after the gate, so a request that only ModSec would block gets the captcha first, and the block once the captcha is solved.

#### Scenario: A ban wins over the captcha of a rule
- **WHEN** a `captcha` action rule matches, the client has not solved the captcha, and LAPI or AppSec bans the request
- **THEN** the response is the ban, with the origin of the step that banned

#### Scenario: The captcha page of a rule is charged by the rate limit
- **WHEN** a `captcha` action rule matches, the client has not solved the captcha, and LAPI has no decision for it
- **AND** a `ratelimit` bucket that matches the request is under its limit
- **AND** no other bucket answers, and AppSec does not ban the request
- **THEN** that bucket charges the request
- **AND** the response is the captcha page with `a=captcha,r=rules`

#### Scenario: ModSec blocks once the captcha is solved
- **WHEN** a `captcha` action rule matches a request that only ModSec would block
- **THEN** a client that has not solved the captcha gets the captcha page, and ModSec is not called
- **AND** a client that has solved it gets the ModSec block

### Requirement: A backoff action stricter than the failure action warns at startup
`bouncer.New` SHALL log one WARN `crowdsec bouncer backoff action stricter than failure action` per subscribed leg (LAPI, AppSec, ModSec) when that leg's effective backoff action ranks above its effective failure action (passthrough < captcha < ban). Attrs SHALL be `leg`, `failureAction`, `backOffAction`. It MUST NOT fail `New`. A router that opens LAPI itself in `stream` or `alone` SHALL NOT warn for LAPI.

#### Scenario: LAPI passthrough with the default backoff ban warns
- **WHEN** a router subscribes to a LAPI instance, sets `bouncerLapiFailureAction: passthrough`, and omits `bouncerLapiBackOffAction`
- **THEN** `New` succeeds
- **AND** one WARN names `leg` `lapi`, `failureAction` `passthrough`, `backOffAction` `ban`

#### Scenario: Defaults do not warn
- **WHEN** a router subscribes to LAPI, AppSec, and ModSec and sets no failure or backoff action
- **THEN** no stricter-than WARN is logged

#### Scenario: Stream owner does not warn for LAPI
- **WHEN** a router opens LAPI in `stream` mode with `bouncerLapiFailureAction: passthrough`
- **THEN** no stricter-than WARN is logged for LAPI

#### Scenario: Unsubscribed leg does not warn
- **WHEN** a router does not subscribe to ModSec and sets `bouncerModsecBackOffAction: ban`
- **THEN** no stricter-than WARN is logged for ModSec

### Requirement: A router with AppSec drops client AppSec control headers from every request
On a router with `bouncerEnabled` true that subscribes to AppSec, the bouncer SHALL remove every inbound header whose name starts with `X-Crowdsec-Appsec-` (any casing) on every request, before client IP resolution, the trusted-client bypass, action rules, and every leg, whatever their outcome. The backend and the legs MUST NOT receive those headers. A router without AppSec MUST NOT remove them.

#### Scenario: Backend does not receive a client control header
- **WHEN** a router with AppSec lets a request through that carries `X-Crowdsec-Appsec-Foo: bar` and `X-Custom: 1`
- **THEN** `next` receives the request without `X-Crowdsec-Appsec-Foo`
- **AND** `next` still receives `X-Custom: 1`

#### Scenario: A non-canonical key is removed
- **WHEN** the inbound header map of a request on a router with AppSec holds the key `x-crowdsec-appsec-transaction-id`
- **THEN** `next` receives no header in the `X-Crowdsec-Appsec-` namespace

#### Scenario: Removal does not depend on the AppSec call
- **WHEN** a request on a router with AppSec carries `X-Crowdsec-Appsec-Foo: bar`
- **AND** a `bypassAppsec` action rule matches it, or the client IP is in `bouncerClientTrustedIps`, or the AppSec gate skips it with backoff action `passthrough`, or no AppSec client is published and `bouncerAppsecFailureAction` is `passthrough`
- **THEN** `next` receives the request without `X-Crowdsec-Appsec-Foo`

#### Scenario: Router without AppSec keeps the headers
- **WHEN** a router that does not subscribe to AppSec lets through a request that carries `X-Crowdsec-Appsec-Foo: bar`
- **THEN** `next` receives `X-Crowdsec-Appsec-Foo: bar`

#### Scenario: Disabled bouncer keeps the headers
- **WHEN** `bouncerEnabled` is false and a request carries `X-Crowdsec-Appsec-Foo: bar`
- **THEN** `next` receives `X-Crowdsec-Appsec-Foo: bar`

### Requirement: Ban page and AppSec share one trace id
When `bouncerTraceHeadersCustomName` is set, the bouncer SHALL derive one trace id per request from the first value of that request header: the value when it is 1 to 200 characters of letters, digits, `_`, `.`, `:`, or `-`, otherwise empty. The ban page `{{ .TraceID }}` and the AppSec policy transaction id SHALL both be that value. When the setting is empty, the AppSec policy transaction id SHALL be empty. A change of `bouncerTraceHeadersCustomName` MUST NOT open a new AppSec client.

#### Scenario: Valid trace value reaches AppSec
- **WHEN** `bouncerTraceHeadersCustomName` is `X-Request-Id` and a request carries `X-Request-Id: req-42` on a router with AppSec
- **THEN** the AppSec request carries `X-Crowdsec-Appsec-Transaction-Id: req-42`

#### Scenario: Invalid trace value is dropped
- **WHEN** `bouncerTraceHeadersCustomName` is `X-Request-Id` and a request carries `X-Request-Id: bad value<x>`
- **THEN** the AppSec request has no `X-Crowdsec-Appsec-Transaction-Id` header
- **AND** a ban page for that request renders `{{ .TraceID }}` empty

#### Scenario: Empty trace value is dropped
- **WHEN** `bouncerTraceHeadersCustomName` is `X-Request-Id` and the request carries no `X-Request-Id`
- **THEN** the AppSec request has no `X-Crowdsec-Appsec-Transaction-Id` header

#### Scenario: Trace header not configured
- **WHEN** `bouncerTraceHeadersCustomName` is empty and a request carries `X-Request-Id: req-42`
- **THEN** the AppSec request has no `X-Crowdsec-Appsec-Transaction-Id` header

#### Scenario: AppSec ban shows the id AppSec used
- **WHEN** `bouncerTraceHeadersCustomName` is `X-Request-Id`, a request carries `X-Request-Id: req-42`, and AppSec answers `ban`
- **THEN** the ban page renders `{{ .TraceID }}` as `req-42`
- **AND** the AppSec request for that request carried `X-Crowdsec-Appsec-Transaction-Id: req-42`

### Requirement: Leg values in the verdict header
With a header name set, each leg SHALL report exactly one value, or none, for a request:

| Value | The leg |
| ----- | ------- |
| `ok` | gave a verdict, and it was to allow |
| `block` | gave a verdict, and it was to block or challenge |
| `fail` | was needed and gave no verdict |
| `backoff` | was skipped by its backoff gate |
| `bypass` | was skipped on purpose: an action rule or, for the rate limit, a request of the captcha page itself |
| `off` | is not used by this router |

The member keys SHALL be `l` (LAPI), `rl` (rate limit), `as` (AppSec), and `ms` (ModSec). A `fail` SHALL be followed by its cause in the member `<key>-r`, whatever the failure action, and no other value SHALL carry that member:

| Cause | Meaning | Legs |
| ----- | ------- | ---- |
| `no-instance` | no Client is published for the instance the router names | all |
| `down` | the backend did not answer, or not in time | `l`, `as`, `ms` |
| `http-<code>` | the backend answered with an HTTP status that is no verdict | `l`, `as`, `ms` |
| `bad-reply` | the backend answered, and the answer was cut or could not be read | `l`, `as` |
| `redis` | the Redis cache read of LAPI, or the rate-limit counter, failed | `l`, `rl` |
| `stale` | the stream is unhealthy and holds no decision for the client | `l` |
| `loading` | no stream load has finished and the store holds no decision for the client | `l` |

The member SHALL be missing when an earlier check answered first, and when the client's connection failed before the rate limit, AppSec, or ModSec had a verdict, or its body failed before AppSec or ModSec had one (the answer is then `a=error`). A client that left SHALL NOT make the rate limit `fail` or `backoff`. A skip by an action rule SHALL win over a missing connection, and `off` SHALL win over a skip by an action rule. A captcha that a cleared gate or a `bypassCaptcha` rule lets through SHALL NOT change the value: whether the request was stopped is read from `a`.

In `stream` and `alone` mode, a request with no matching decision SHALL be `ok` only when at least one stream load has finished and the stream counts as healthy. Before the first load it SHALL be `fail` with `l-r=loading`, and the request SHALL still continue as "Live stream and alone lookup uses one Store entry" and the failure-action rules say.

#### Scenario: LAPI allows
- **WHEN** the client has no decision in the cache or in a live LAPI answer, or `bouncerOriginBasedDecisionRemap` turns its decision into a pass
- **THEN** the header has `l=ok`

#### Scenario: LAPI has a decision
- **WHEN** the client has a ban or captcha decision, also when a solved captcha or a `bypassCaptcha` rule lets the request pass, and also when another query of the same lookup failed
- **THEN** the header has `l=block`
- **AND** a captcha decision that was let through reports `a=pass`

#### Scenario: LAPI gives no verdict
- **WHEN** the LAPI connection is not published, LAPI does not answer the live lookup, LAPI answers it with HTTP 403, LAPI answers it with no JSON, the Redis cache read fails, the stream is unhealthy and holds no decision for the client, or no stream load has finished and the store holds no decision for the client
- **THEN** the header has `l=fail` followed by `l-r=no-instance`, `l-r=down`, `l-r=http-403`, `l-r=bad-reply`, `l-r=redis`, `l-r=stale`, or `l-r=loading`, in that order, whatever the failure action

#### Scenario: A gate skips the leg
- **WHEN** the LAPI, rate-limit, AppSec, or ModSec gate is backing off
- **THEN** that leg's value is `backoff`, whatever its backoff action

#### Scenario: Rate limit allows
- **WHEN** the client is under every limit, no bucket matches, or the buffered sliding window counts on this replica during a Redis outage and is under its limit
- **THEN** the header has `rl=ok`

#### Scenario: Rate limit blocks
- **WHEN** a `ratelimit` or `captcha` bucket is over its limit
- **THEN** the header has `rl=block`

#### Scenario: Rate limit gives no verdict
- **WHEN** the counter returns an error while the client is still connected, or the rate-limit instance the router names has no owner
- **THEN** the header has `rl=fail` followed by `rl-r=redis` or `rl-r=no-instance`, in that order
- **AND** with a missing owner the request still continues and nothing is charged

#### Scenario: Client leaves before the rate limit answers
- **WHEN** the client cancels before the counter answers, or while the rate-limit gate is backing off, on a router that uses the four legs
- **THEN** the header is `a=error,r=client-disconnected,l=ok`, with no `rl`, `as`, or `ms` member

#### Scenario: Requests of the captcha page
- **WHEN** a widget asset or a challenge-form POST skips the buckets of a router with a usable captcha
- **THEN** the header has `rl=bypass`

#### Scenario: AppSec allows
- **WHEN** AppSec answers HTTP 200, also when the body is over the response limit or has no readable action
- **THEN** the header has `as=ok`

#### Scenario: AppSec blocks
- **WHEN** AppSec returns the action `ban`, `captcha`, `challenge`, or one the plugin does not know
- **THEN** the header has `as=block`

#### Scenario: AppSec gives no verdict
- **WHEN** the AppSec connection is not published, or AppSec is unreachable, answers 401, 500 or an unexpected status, or answers 403 with no readable action
- **THEN** the header has `as=fail` followed by `as-r=no-instance`, `as-r=down`, `as-r=http-<code>`, or `as-r=bad-reply`, in that order, also when the failure action is `passthrough`

#### Scenario: ModSec verdicts
- **WHEN** the sidecar answers 2xx, answers 3xx or 4xx, or its connection is not published or gives no verdict
- **THEN** the header has `ms=ok`, `ms=block`, or `ms=fail`, in that order
- **AND** `ms=fail` is followed by `ms-r=no-instance`, `ms-r=down`, or `ms-r=http-<code>`

#### Scenario: Legs skipped on purpose
- **WHEN** an action rule skips a leg of a router that uses the four legs
- **THEN** that leg is `bypass` while the other legs report their own value

#### Scenario: Legs the router does not use
- **WHEN** a router that uses only LAPI allows a request
- **THEN** the header is `a=pass,l=ok,rl=off,as=off,ms=off`

#### Scenario: Trusted client
- **GIVEN** a `ban` action rule and a CrowdSec ban that both match the client
- **WHEN** the client address is in `bouncerClientTrustedIPs`
- **THEN** the request reaches `next` with `a=pass,r=trusted`, and no leg member or `rules`

#### Scenario: Legs with no value
- **WHEN** a `ban` action rule matches, or the client disconnects while its body is read for AppSec on a router that uses the four legs
- **THEN** the header is `a=ban,r=rules,rules=<name>`, or `a=error,r=client-disconnected,l=ok,rl=ok`, in that order

### Requirement: No response leaves with an unfinished verdict value
With a header name set, every response the router writes, and every request it hands to `next`, SHALL carry one header of that name from the router. The value SHALL start with `a=`, SHALL hold each key at most once, and SHALL NOT be a list of leg members alone. This SHALL hold for every status and method, HEAD included.

- The plugin's own error answers SHALL carry `a=error` and a reason: `body-too-large` (HTTP 413 over `modsecBodyLimit`), `challenge-unanswered` (HTTP 404 under `/crowdsec-internal/challenge/`), and `client-address` (HTTP 502 for a client address that cannot be read). The members of the legs that ran SHALL follow.
- When the request arrives, the router SHALL set the header to `a=error,r=unfinished`, in place of any value already there, so the inner of two chained routers decides the value. The verdict SHALL replace it in one write, complete. `a=error,r=unfinished` SHALL stay only when the router panics before it has a verdict.
- A relayed AppSec answer whose `user_headers` carry the same name SHALL have the router's value, complete with the leg members, not the AppSec one.
- When a relayed AppSec action is empty after serialization, the value SHALL be `a=unknown,r=appsec` followed by the leg members.
- A ModSec block whose sidecar response carries the same name SHALL keep the sidecar's value, as `core_plugin_modsecurity_inspect` "Copied block omits hop-by-hop response headers" says.
- What the backend, another middleware, or Traefik does with the header after the router handed the request to `next` is outside this requirement.

#### Scenario: Client address cannot be read
- **WHEN** a header name is set and `GetRemoteIP` returns an error
- **THEN** the response is HTTP 502 with `a=error,r=client-address` and no leg member

#### Scenario: Panic in a leg
- **WHEN** a header name is set and a leg panics before the router has a verdict
- **THEN** the response header is `a=error,r=unfinished`

#### Scenario: Unanswered challenge path
- **WHEN** a header name is set, the router uses the four legs, and AppSec allows a request under `/crowdsec-internal/challenge/`
- **THEN** the response is HTTP 404 with `a=error,r=challenge-unanswered,l=ok,rl=ok,as=ok`

#### Scenario: Body over the ModSec limit
- **WHEN** a header name is set, the router uses the four legs, and the body is over `modsecBodyLimit`
- **THEN** the response is HTTP 413 with `a=error,r=body-too-large,l=ok,rl=ok,as=ok`

#### Scenario: Client body errors
- **WHEN** a header name is set and the body of a request fails on a WAF leg: client gone, server read timeout, unreadable body, or body read deadline
- **THEN** the header is the `a=error` value of that failure followed by the members of the legs before it
- **AND** the failing leg has no member

#### Scenario: HEAD request that is banned
- **WHEN** a header name is set and a banned client sends HEAD
- **THEN** the response has no body and carries the same header value a GET gets

#### Scenario: Widget asset of the captcha page
- **WHEN** a header name is set, the client has a captcha decision, and it requests a same-origin widget asset
- **THEN** the request reaches `next` with `a=pass`, `l=block` and, when the router uses the rate limit, `rl=bypass` (`rl=off` when it does not)

#### Scenario: Captcha page, solved redirect, and downgrade
- **WHEN** a header name is set, the router uses only LAPI, and the client has a captcha decision with origin `cscli`
- **THEN** the challenge page has `a=captcha,r=lapi,o=cscli,l=block`
- **AND** the 302 after a solve, and the 302 of a second-tab form POST, have `a=captcha,r=solved,l=block`
- **AND** a router without a usable captcha answers with `a=ban,r=captcha-downgrade,l=block`

#### Scenario: Captcha let through
- **WHEN** a header name is set and a cleared gate or a `bypassCaptcha` rule lets the request continue after a leg asked for a captcha
- **THEN** the request reaches `next` with `a=pass` and that leg's own value: `block`, `fail`, or `backoff`

#### Scenario: Captcha action rule
- **WHEN** a header name is set, the router uses the four legs, a `captcha` action rule matches, AppSec allows, and the client has not solved the captcha
- **THEN** the header is `a=captcha,r=rules,l=ok,rl=ok,as=ok`
- **AND** once the client solved it, the request reaches `next` with `a=pass,l=ok,rl=ok,as=ok,ms=ok`

#### Scenario: AppSec relay with the same header name
- **WHEN** a header name is set, the router uses LAPI and AppSec, and AppSec returns `challenge` with a page and `user_headers` that carry the configured header name in any casing
- **THEN** the response has one header of that name, `a=captcha,r=challenge,l=ok,rl=off,as=block`

#### Scenario: AppSec action with no usable character
- **WHEN** a header name is set, the router uses only AppSec, and AppSec returns a page with an action made only of non-ASCII characters
- **THEN** the header is `a=unknown,r=appsec,l=off,rl=off,as=block`

#### Scenario: Sidecar sends the same header name
- **WHEN** a header name is set and the sidecar's HTTP 403 carries the configured header name
- **THEN** the response has the sidecar's value only

#### Scenario: Two routers in a chain
- **WHEN** two enabled bouncers with the same header name are chained and the request passes both
- **THEN** the response has one header, with the value of the inner one

### Requirement: The verdict header is a dictionary with closed values

When `bouncerRemediationHeadersCustomName` is non-empty, every response this bouncer writes, and every request it hands to `next`, SHALL set that header to a Structured Fields Dictionary (RFC 9651) with short keys (the leg members are `l`, `rl`, `as`, and `ms`, a failure cause adds `-r` to the key of its leg, and the matching action rules are `rules`), members joined by `,` with no space: `a=<kind>,r=<reason>`, then `o=<origin>` or `b=<bucket>` when the reason carries one, then the members of "The verdict header reports the state of every leg", then `m=observe` on a verdict that was not applied (`core_plugin_middleware_observe-only`). Each value SHALL be a token when it is one (a letter or `*` first, then tchar, `:` or `/`), otherwise a quoted string with `\` and `"` escaped. Bytes a string cannot hold (controls, DEL, non-ASCII) SHALL be dropped and surrounding spaces trimmed; a member left empty SHALL be omitted, and a relayed AppSec action left empty SHALL be `a=unknown`. An AppSec action outside the closed table SHALL be the `a` value, serialized the same way. Consumers SHALL read members by key, not by position. Empty header name SHALL still omit the header. A disabled bouncer and a startup 503 MUST NOT set this header. The plugin MUST NOT emit `allow: pass`.

Only two reasons carry an extra member: `lapi` takes `o` (the metrics origin) and `ratelimit` takes `b` (the bucket name). The closed vocabulary is:

| Header | Meaning |
| ------ | ------- |
| `a=ban,r=rules` | Matching action rule applied ban |
| `a=ban,r=lapi` | CrowdSec decision type ban, empty metrics origin |
| `a=ban,r=lapi,o=<origin>` | CrowdSec decision type ban; `o` is the metrics origin |
| `a=ban,r=lapi-failure` | LAPI down / unpublished, fail-closed ban |
| `a=ban,r=lapi-backoff` | LAPI live/none gate backing off, backoff action `ban` (no GET sent) |
| `a=ban,r=stream-unhealthy` | Stream miss + unhealthy, fail-closed ban |
| `a=ban,r=cache-fail` | LAPI Redis cache read failed (any error), failure action `ban` |
| `a=ban,r=appsec` | AppSec JSON `action: ban` |
| `a=ban,r=appsec-challenge-empty` | AppSec `action: challenge` with empty body (fail-closed to ban page) |
| `a=ban,r=appsec-action-empty` | AppSec action other than `allow` / `ban` / `captcha` / `challenge` with empty body (fail-closed to ban page) |
| `a=ban,r=appsec-failure` | AppSec down / unusable verdict, fail-closed ban |
| `a=ban,r=appsec-backoff` | AppSec gate backing off, backoff action `ban` (AppSec not called) |
| `a=ban,r=modsec` | CRS sidecar copied 3xx/4xx block |
| `a=ban,r=modsec-failure` | ModSec sidecar down / unpublished, failure action `ban` (RemediationReason `MODSEC`) |
| `a=ban,r=modsec-backoff` | ModSec gate backing off, backoff action `ban` (sidecar not called; RemediationReason `MODSEC`) |
| `a=ban,r=ratelimit,b=<bucket>` | A rate-limit bucket with `action: ratelimit` answered, or a `captcha` bucket answered as `ratelimit` (`bypassCaptcha`, or no usable captcha); `b` is the bucket name |
| `a=ban,r=ratelimit-failure` | Rate-limit counter could not answer, failure action `ban` |
| `a=ban,r=ratelimit-backoff` | Rate-limit Redis gate backing off, backoff action `ban` |
| `a=ban,r=captcha-downgrade` | Kind was captcha; this router served a ban page (unsubscribed / unpublished / invalid captcha client) |
| `a=ban,r=captcha-failure` | Kind was captcha, the captcha Redis could not answer, failure action `ban` |
| `a=ban,r=captcha-backoff` | Kind was captcha, captcha Redis gate backing off, backoff action `ban` |
| `a=captcha,r=rules` | Matching action rule applied captcha |
| `a=captcha,r=lapi` / `a=captcha,r=lapi,o=<origin>` | CrowdSec decision type captcha (same origin encoding) |
| `a=captcha,r=lapi-failure` | LAPI fail-closed captcha |
| `a=captcha,r=lapi-backoff` | LAPI live/none gate backing off, backoff action `captcha` |
| `a=captcha,r=stream-unhealthy` | Stream fail-closed captcha |
| `a=captcha,r=cache-fail` | LAPI Redis cache read failed (any error), failure action `captcha` |
| `a=captcha,r=appsec-failure` | AppSec fail-closed captcha |
| `a=captcha,r=appsec-backoff` | AppSec gate backing off, backoff action `captcha` |
| `a=captcha,r=modsec-failure` | ModSec sidecar down / unpublished, failure action `captcha` |
| `a=captcha,r=modsec-backoff` | ModSec gate backing off, backoff action `captcha` |
| `a=captcha,r=ratelimit,b=<bucket>` | Router captcha page for a rate-limit bucket with `action: captcha`; `b` is the bucket name |
| `a=captcha,r=ratelimit-failure` | Rate-limit counter could not answer, failure action `captcha` |
| `a=captcha,r=ratelimit-backoff` | Rate-limit Redis gate backing off, backoff action `captcha` |
| `a=captcha,r=ratelimit` | Router captcha page for a challenge-marker POST that the rate-limit leg's captcha gate answered with the challenge again (no bucket answered) |
| `a=captcha,r=appsec` | Router captcha page for an AppSec JSON `action: captcha`, or for a challenge-marker POST that AppSec let through |
| `a=captcha,r=challenge` | AppSec bot-detection `action: challenge` with non-empty body |
| `a=captcha,r=solved` | 302 after a successful solve (token pass or second-tab captcha-form POST) |
| `a=captcha,r=unchecked` | 302 for a captcha form that no check of the router validates (`core_plugin_middleware_observe-only`) |
| `a=error,r=client-disconnected` | Client gone during an AppSec or ModSec body copy, or before the rate-limit counter answered |
| `a=error,r=server-read-timeout` | Entry point `readTimeout` cut an AppSec or ModSec body copy (HTTP 499 on HTTP/1.1, HTTP 400 on HTTP/2) |
| `a=error,r=client-body-read` | Client body could not be read whole during an AppSec or ModSec body copy (HTTP 400) |
| `a=error,r=body-read-timeout` | A body of unknown length did not arrive within the leg's `appsecBodyReadTimeout` or `modsecBodyReadTimeout` (HTTP 400), whatever the leg's failure action |
| `a=error,r=body-too-large` | Body over `modsecBodyLimit` (HTTP 413). |
| `a=error,r=challenge-unanswered` | AppSec did not answer a request under `/crowdsec-internal/challenge/` (HTTP 404). |
| `a=error,r=unfinished` | The router panicked, or ended without a verdict. |
| `a=error,r=client-address` | The client address could not be read (HTTP 502). |
| `a=unknown,r=appsec` | Relayed AppSec answer whose action has no character the header can hold. |
| `a=pass` | No check answered and the request went to `next`; no `r`. |
| `a=pass,r=trusted` | The client is in `bouncerClientTrustedIPs`; no leg member and no `rules`. |

The LAPI `o` member SHALL be the usage-metrics origin already returned by `LookupRemediation` / `LiveLookup` (`MetricsOrigin`), serialized as above; `lists:<name>` stays a token. Empty origin omits `o`. The plugin MUST NOT change `MetricsOrigin` or DecisionStore packing. Plugin origins, including `plugin:rules:<name>`, and AppSec specials are reason tokens, never an `o` member. A metrics origin that starts with `plugin:rules:` SHALL map to closed reason `rules`. A metrics origin that starts with `plugin:ratelimit:` SHALL map to reason `ratelimit` with the rest of the origin (the bucket name) as `b`, serialized as above. Origin `plugin:ratelimit_failure` SHALL map to closed reason `ratelimit-failure`. Origin `plugin:ratelimit` (no bucket) SHALL map to reason `ratelimit` with no `b`. A `*-backoff` reason SHALL be passed to the writer by the leg that answered the gate skip, never derived from the metrics origin: a backoff answer shares its leg's failure origin (`plugin:lapi_failure`, `plugin:appsec_failure`, `plugin:modsec_failure`), and that origin SHALL keep mapping to `<leg>-failure`. Client address stays `pkg/ip.GetRemoteIP` on `clientRequest`; this header MUST NOT reconstruct identity.

The bouncer SHALL format ban, AppSec relay, disconnect, client-body, captcha-downgrade, captcha challenge-page, and captcha solved values. `pkg/captcha` MUST NOT own the closed table. Captcha SHALL receive the already-formatted challenge-page and solved values. Pass 302 and Check-true form POST SHALL write the solved value, `a=captcha,r=solved`.

#### Scenario: LAPI crowdsec origin on a ban
- **WHEN** `bouncerRemediationHeadersCustomName` is `X-Remediation`
- **AND** lookup is CrowdSec ban with metrics origin `crowdsec`
- **THEN** the response header `X-Remediation` is `a=ban,r=lapi,o=crowdsec`

#### Scenario: Lists origin stays a token
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** lookup is CrowdSec ban with metrics origin `lists:firehol_level1`
- **THEN** the header value is `a=ban,r=lapi,o=lists:firehol_level1`

#### Scenario: Empty LAPI origin omits o
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** lookup is CrowdSec ban with empty metrics origin
- **THEN** the header value is `a=ban,r=lapi`

#### Scenario: Action-rule ban is rules
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** a matching action rule applies ban
- **THEN** the header value is `a=ban,r=rules`

#### Scenario: Action-rule captcha is rules
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** a matching action rule applies captcha
- **THEN** the header value is `a=captcha,r=rules`

#### Scenario: Captcha-downgrade on an unsubscribed router
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** the remediation kind is captcha
- **AND** this bouncer did not subscribe to captcha
- **THEN** the response is a ban
- **AND** the header value is `a=ban,r=captcha-downgrade`

#### Scenario: GetRemoteIP error is HTTP 502
- **WHEN** `GetRemoteIP` returns an error
- **THEN** the response status is 502
- **AND** the body is plain text `Bad Gateway`
- **AND** the header value is `a=error,r=client-address`

#### Scenario: Pass path carries a=pass
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** the request is skipped to next by action rules, remapped to pass, or otherwise calls `next` without a remediating writer
- **THEN** the header value starts with `a=pass` and has no `r`

#### Scenario: Empty name still disables
- **WHEN** `bouncerRemediationHeadersCustomName` is empty
- **AND** the bouncer writes a ban page
- **THEN** no structured remediation header is set

#### Scenario: AppSec captcha verdict is a=captcha,r=appsec
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** AppSec returns `action` `captcha` and this router serves its captcha challenge page
- **THEN** the header value is `a=captcha,r=appsec`

#### Scenario: Bodyless unknown AppSec action is a=ban,r=appsec-action-empty
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** AppSec returns an action other than `allow`, `ban`, `captcha`, or `challenge` with empty `user_body_content`
- **THEN** the header value is `a=ban,r=appsec-action-empty`

#### Scenario: ModSec copied block is a=ban,r=modsec
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** the sidecar returns HTTP 403
- **THEN** the header value is `a=ban,r=modsec`

#### Scenario: ModSec failure ban is a=ban,r=modsec-failure
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** the sidecar is unreachable and `bouncerModsecFailureAction` is `ban`
- **THEN** the header value is `a=ban,r=modsec-failure`
- **AND** the usage-metrics origin is `plugin:modsec_failure`

#### Scenario: Backoff ban is labelled per leg
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** the LAPI, AppSec, or ModSec gate is backing off and that leg's backoff action is `ban`
- **THEN** the header value is `a=ban,r=lapi-backoff`, `a=ban,r=appsec-backoff`, or `a=ban,r=modsec-backoff`
- **AND** the usage-metrics origin is that leg's failure origin

#### Scenario: Backoff captcha is labelled per leg
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** the AppSec gate is backing off, `bouncerAppsecBackOffAction` is `captcha`, and the router serves its captcha page
- **THEN** the header value is `a=captcha,r=appsec-backoff`

#### Scenario: Backoff passthrough is a pass
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** a gate is backing off and that leg's backoff action is `passthrough`
- **THEN** the header value is `a=pass`, and the state of that leg is `backoff`

#### Scenario: Rate-limit deny carries the bucket name
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** bucket `login` with `action: ratelimit` is over its limit
- **THEN** the header value is `a=ban,r=ratelimit,b=login`

#### Scenario: Captcha bucket challenge carries the bucket name
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** bucket `per-ip-soft` with `action: captcha` answers with this router's captcha challenge page
- **THEN** the header value is `a=captcha,r=ratelimit,b=per-ip-soft`

#### Scenario: Rate-limit failure is a closed reason
- **WHEN** `bouncerRemediationHeadersCustomName` is set
- **AND** the rate-limit counter returns an error and `rateLimitFailureAction` is `ban`
- **THEN** the header value is `a=ban,r=ratelimit-failure`

#### Scenario: Body read timeout header
- **WHEN** `bouncerRemediationHeadersCustomName` is `X-Remediation`
- **AND** a WAF leg's body read deadline expires
- **THEN** the response header `X-Remediation` is `a=error,r=body-read-timeout`

### Requirement: The verdict header reports the state of every leg
When `bouncerRemediationHeadersCustomName` is set, every response of the router SHALL carry that header with one member per leg the request went past. The member keys SHALL be `l`, `rl`, `as` and `ms`, in that order, which is the order the legs run in. They SHALL follow `a`, `r`, the `o` or `b` member and the `rules` member, joined by `,` with no space. The value of a leg SHALL be one of the tokens in "Leg values in the verdict header".

- `a` and `r` SHALL keep their meaning: what was done, and which check decided. A request the router hands to `next` SHALL carry `a=pass` and no `r`, because no check decided. The one exception is a trusted client: it skips the router as a whole, so its value SHALL be `a=pass,r=trusted`, with no leg member and no `rules`.
- The members SHALL be added to every value of "The verdict header is a dictionary with closed values", to the solved redirect, and to relayed AppSec answers. A spec that quotes a header value quotes it without the leg members.
- The leg value SHALL be the state of the leg, never the action taken for it.
- When action rules match, the value SHALL carry `rules=<names>` before the leg members, whatever the tokens of the rules, on a request that goes to `next` too. The names SHALL be in list order, joined by `:`, which no rule name contains. When a `ban` rule matches, `rules` SHALL be the first ban rule alone. A matching rule whose skip was dropped (a path with more than one reading, the AppSec challenge prefix) SHALL still be named. Names left empty by the serialization SHALL give `rules=unknown`. Without a matching rule, and for a trusted client, the member SHALL be omitted.
- While `bouncerRemediationHeadersCustomName` is empty, no response SHALL carry the header and no state SHALL be computed for it.
- A router with `bouncerEnabled: false` SHALL NOT set the header.
- The header SHALL NOT change which leg runs, any failure or backoff action, any gate, or any metric. The states of one request SHALL NOT be visible to another request.

#### Scenario: All healthy, allowed
- **GIVEN** a router that uses the four legs and has a header name
- **WHEN** every leg allows the request
- **THEN** the header is `a=pass,l=ok,rl=ok,as=ok,ms=ok`

#### Scenario: AppSec backing off, ModSec down, both passthrough
- **GIVEN** a router that uses the four legs and has a header name
- **WHEN** the AppSec gate is backing off, the ModSec sidecar is unreachable, and both answers are `passthrough`
- **THEN** the header is `a=pass,l=ok,rl=ok,as=backoff,ms=fail,ms-r=down`

#### Scenario: AppSec down (passthrough), ModSec blocks
- **GIVEN** a router that uses the four legs and has a header name
- **WHEN** AppSec is unreachable with failure action `passthrough` and the sidecar answers HTTP 403
- **THEN** the header is `a=ban,r=modsec,l=ok,rl=ok,as=fail,as-r=down,ms=block`

#### Scenario: ModSec down, failure action ban
- **GIVEN** a router that uses the four legs and has a header name
- **WHEN** the sidecar is unreachable and `bouncerModsecFailureAction` is `ban`
- **THEN** the header is `a=ban,r=modsec-failure,l=ok,rl=ok,as=ok,ms=fail,ms-r=down`

#### Scenario: Rule skips AppSec
- **GIVEN** a router that uses the four legs and has a header name
- **WHEN** the `bypassAppsec` rule `no-appsec` matches and the other legs allow the request
- **THEN** the header is `a=pass,rules=no-appsec,l=ok,rl=ok,as=bypass,ms=ok`

#### Scenario: Two rules match
- **GIVEN** a router that uses the four legs and has a header name
- **WHEN** the `bypassAppsec` rule `no-appsec` and the `bypassRateLimit` rule `health` match, in that list order
- **THEN** the header is `a=pass,rules=no-appsec:health,l=ok,rl=bypass,as=bypass,ms=ok`

#### Scenario: Rule bans
- **WHEN** a header name is set and the `ban` rule `deny` matches
- **THEN** the header is `a=ban,r=rules,rules=deny`

#### Scenario: LAPI bans
- **GIVEN** a router that uses the four legs and has a header name
- **WHEN** the client has a CrowdSec ban with origin `CAPI`
- **THEN** the header is `a=ban,r=lapi,o=CAPI,l=block`

#### Scenario: Leg members follow the bucket name
- **WHEN** a header name is set, the router uses LAPI and the rate limit, and bucket `login` with `action: ratelimit` is over its limit
- **THEN** the header is `a=ban,r=ratelimit,b=login,l=ok,rl=block`

#### Scenario: No leg in use
- **WHEN** a header name is set on a router that uses no leg
- **THEN** the header of a request that no action rule answers is `a=pass,l=off,rl=off,as=off,ms=off`

#### Scenario: No header name
- **WHEN** `bouncerRemediationHeadersCustomName` is empty
- **THEN** no response carries a verdict header
- **AND** a header that an earlier middleware set is not changed

#### Scenario: Disabled bouncer reports nothing
- **WHEN** `bouncerEnabled` is `false` and a header name is set
- **THEN** the request reaches `next` with no header from the plugin
