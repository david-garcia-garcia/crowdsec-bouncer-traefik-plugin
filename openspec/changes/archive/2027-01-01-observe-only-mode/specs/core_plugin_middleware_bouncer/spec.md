## ADDED Requirements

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

## MODIFIED Requirements

### Requirement: A missing subscribed client uses that leg's failure action
A missing subscribed LAPI client SHALL use this router's LAPI failure action. A missing subscribed AppSec client SHALL use this router's AppSec failure action when the request reaches AppSec. A missing subscribed captcha client SHALL ban a captcha verdict. A missing subscribed ModSec client SHALL use this router's `bouncerModsecFailureAction` when the request reaches ModSec. A missing subscribed rate-limit client SHALL charge no bucket and the request SHALL continue to the AppSec step; the router has no rate-limit failure action of its own, because the policy is the owner's, and it logs the loss once (`core_plugin_ratelimit_client` "A subscriber logs the loss and return of its rate-limit owner"). `New` MUST NOT wait for a client to be published. A leg the bouncer did not subscribe to is not part of that check.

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

## REMOVED Requirements

### Requirement: Structured remediation header values
**Reason**: Its scenarios for responses without the header no longer apply: every response carries it when a header name is set. Replaced by "The verdict header is a dictionary with closed values".

**Migration**: Read the header by key, and take `a=pass` instead of a missing header as a request that passed.

### Requirement: The verdict header can report the state of every leg
**Reason**: The states are always part of the header, so the setting and its scenarios are gone. Replaced by "The verdict header reports the state of every leg".

**Migration**: Remove `bouncerRemediationHeadersLegStates` from the configuration.
