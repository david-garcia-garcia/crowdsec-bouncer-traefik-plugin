## Purpose

Observe mode: a router evaluates requests and reports what it would have answered, without answering it. This capability owns the five settings, what an observed step does, how the verdict header marks it, and the answers that stay in every mode. On a step that observes, it overrides what the other specs say about writing a ban, a captcha, a challenge, or a rate-limit answer.

## ADDED Requirements

### Requirement: Five per-router settings choose what observes
`bouncerObserveOnly`, `bouncerLapiObserveOnly`, `bouncerRateLimitObserveOnly`, `bouncerAppsecObserveOnly` and `bouncerModsecObserveOnly` SHALL be booleans, default `false`, read by the router that has `bouncerEnabled`. The first SHALL make every leg and the `ban` and `captcha` rows of `bouncerActionRules` observe, whatever the other four say. Each of the others SHALL make its own leg observe and nothing else. They SHALL NOT be part of any shared instance.

#### Scenario: All false
- **WHEN** none of the five settings is set
- **THEN** every leg and every action rule answers as without them
- **AND** no verdict header has the member `m`

#### Scenario: Global wins over a leg setting
- **WHEN** `bouncerObserveOnly` is `true` and `bouncerLapiObserveOnly` is `false`
- **AND** the client has a CrowdSec ban
- **THEN** the request reaches `next`

#### Scenario: One leg observes, another enforces
- **WHEN** only `bouncerLapiObserveOnly` is `true`, the client has a CrowdSec ban, and ModSec blocks the request
- **THEN** the response is the ModSec block

#### Scenario: Two routers share one leg
- **WHEN** two routers use the same LAPI instance and only the first sets `bouncerLapiObserveOnly`
- **THEN** a banned client reaches `next` on the first router and gets the ban page on the second

### Requirement: An observed leg runs and does not answer
An observed leg SHALL call its backend, charge its counters, and report to its gate as an enforcing leg does. Where it would have answered with a ban, a captcha, a challenge, or a rate-limit answer, it SHALL write nothing to the client, and the request SHALL continue to the next leg. This SHALL include its failure action, its backoff action, `bouncerLapiRedisFailureAction`, and a captcha downgrade. The rate limit SHALL stop its walk at the bucket where it stops when enforcing.

#### Scenario: Observed failure action does not block
- **WHEN** AppSec observes, is unreachable, and `bouncerAppsecFailureAction` is `ban`
- **THEN** the request continues to ModSec

#### Scenario: Observed backoff action does not block
- **WHEN** ModSec observes, its gate is backing off, and `bouncerModsecBackOffAction` is `ban`
- **THEN** the request reaches `next` and the sidecar is not called

#### Scenario: Observed rate limit counts as when enforcing
- **WHEN** the rate limit observes and `ratelimit` bucket `login`, first in the list, is over its limit
- **THEN** the request continues with no `Retry-After` and no `X-RateLimit-*` header
- **AND** the buckets after `login` are not charged

#### Scenario: Observed ModSec block
- **WHEN** ModSec observes and the sidecar answers HTTP 403
- **THEN** the request reaches `next` with its body whole
- **AND** no header of the sidecar answer reaches the client

### Requirement: Global observe covers action rules
With `bouncerObserveOnly` on, a matching `ban` or `captcha` action rule SHALL be reported and SHALL NOT answer, and every leg SHALL then run. The `bypass*` actions of every matching rule SHALL apply in every mode. The four leg settings SHALL NOT change what a `ban` or `captcha` rule does. A `captcha` rule SHALL keep replacing an AppSec captcha or challenge verdict in every mode.

#### Scenario: Ban rule observed
- **WHEN** `bouncerObserveOnly` is `true`, the `ban` rule `deny-admin` matches, and every leg allows the request
- **THEN** the request reaches `next` with `a=ban,r=rules,rules=deny-admin,l=ok,rl=ok,as=ok,ms=ok,m=observe`

#### Scenario: Captcha rule observed
- **WHEN** `bouncerObserveOnly` is `true`, a `captcha` rule matches, and the visitor has not solved the captcha
- **THEN** no captcha page is served and ModSec inspects the request
- **AND** the header starts with `a=captcha,r=rules` and ends with `m=observe`

#### Scenario: Bypass rule next to an observed ban rule
- **WHEN** `bouncerObserveOnly` is `true`, and a `ban` rule and a `bypassAppsec` rule match
- **THEN** AppSec is not called and the header has `as=bypass`

#### Scenario: Leg setting leaves rules enforcing
- **WHEN** only `bouncerAppsecObserveOnly` is `true` and a `captcha` rule matches an unsolved visitor
- **THEN** the captcha page is served with a header without `m`

### Requirement: The verdict header marks a verdict that was not applied
An observed verdict SHALL write the `a`, `r`, `o` and `b` an enforcing router writes, then `rules` and the leg members, then `m=observe` as the last member. When several steps would have answered, the values SHALL be those of the first. When a later step really answers, the header SHALL be that answer, without `m`. `m` SHALL NOT appear with `a=pass`. A leg member SHALL report the state of the leg, observed or not. An observed verdict SHALL add no log line.

#### Scenario: LAPI observed
- **GIVEN** a router that uses the four legs, with `bouncerLapiObserveOnly` on
- **WHEN** the client has a CrowdSec ban with origin `CAPI` and the other legs allow the request
- **THEN** the header is `a=ban,r=lapi,o=CAPI,l=block,rl=ok,as=ok,ms=ok,m=observe`

#### Scenario: Two observed verdicts
- **GIVEN** a router that uses the four legs, with `bouncerObserveOnly` on
- **WHEN** the client has a CrowdSec ban with origin `CAPI` and bucket `login` is over its limit
- **THEN** the header is `a=ban,r=lapi,o=CAPI,l=block,rl=block,as=ok,ms=ok,m=observe`

#### Scenario: A later leg really blocks
- **GIVEN** a router that uses the four legs, with only `bouncerLapiObserveOnly` on
- **WHEN** the client has a CrowdSec ban and the sidecar answers HTTP 403
- **THEN** the header is `a=ban,r=modsec,l=block,rl=ok,as=ok,ms=block`

#### Scenario: Observed failure
- **GIVEN** a router that uses the four legs, with `bouncerAppsecObserveOnly` on and `bouncerAppsecFailureAction` `ban`
- **WHEN** AppSec is unreachable and the other legs allow the request
- **THEN** the header is `a=ban,r=appsec-failure,l=ok,rl=ok,as=fail,as-r=down,ms=ok,m=observe`

#### Scenario: Nothing would have answered
- **WHEN** `bouncerObserveOnly` is `true` and every leg of a four-leg router allows the request
- **THEN** the header is `a=pass,l=ok,rl=ok,as=ok,ms=ok`

#### Scenario: No header name
- **WHEN** a leg observes and `bouncerRemediationHeadersCustomName` is empty
- **THEN** the request continues and no verdict header is written

### Requirement: Errors of the plugin let an observed request through whole
With `bouncerObserveOnly` on, a request whose client address cannot be read SHALL go to `next` with no leg and no action rule evaluated, and the plugin SHALL NOT guess an address. With ModSec observed, a body over `modsecBodyLimit` SHALL NOT be answered with HTTP 413: the request SHALL continue uninspected by ModSec. In both cases the application SHALL receive the body whole.

#### Scenario: Unreadable client address
- **WHEN** `bouncerObserveOnly` is `true` and the client address cannot be read
- **THEN** the request reaches `next` with `a=error,r=client-address,m=observe`

#### Scenario: Body over the ModSec limit
- **WHEN** ModSec observes on a router that uses the four legs and the body, with `Content-Length` or without it, is over `modsecBodyLimit`
- **THEN** `next` receives the same bytes the client sent
- **AND** the header is `a=error,r=body-too-large,l=ok,rl=ok,as=ok,m=observe`, with no `ms` member

### Requirement: Connection errors are answered in every mode
A body that does not arrive within the read deadline of a WAF leg, a body that cannot be read, a body cut by the server read timeout, and a client that left SHALL be answered as when enforcing, in every mode, with a header without `m`.

#### Scenario: Body read deadline while observing
- **WHEN** `bouncerObserveOnly` is `true` and a body of unknown length does not arrive within `modsecBodyReadTimeout`
- **THEN** the response is HTTP 400 and `next` is not called
- **AND** the header starts with `a=error,r=body-read-timeout` and has no `m`

#### Scenario: Client gone while observing
- **WHEN** `bouncerObserveOnly` is `true` and the client disconnects while its body is read
- **THEN** the recorded status is 499 and the header has no `m`

### Requirement: Observed captchas report only visitors who would see one
An observed captcha SHALL check whether the visitor already solved it, with the gate mode of the router, and SHALL NOT report a solved one. It SHALL NOT call the captcha provider and SHALL NOT set a gate cookie. An observed rate limit SHALL NOT charge a captcha form that an enforcing one does not charge.

#### Scenario: Visitor with a valid solve
- **WHEN** LAPI observes, the client has a captcha decision, and its captcha gate is clear
- **THEN** the header is `a=pass` with `l=block` and no `m`

#### Scenario: Router without a usable captcha
- **WHEN** LAPI observes, the client has a captcha decision, and the router has no usable captcha
- **THEN** the request reaches `next` and the header starts with `a=ban,r=captcha-downgrade`

### Requirement: A leftover captcha form never reaches the application
On a router where something observes and that has a usable captcha, a request with a `Content-Length` that carries the captcha form, that no enforcing step answered and that no `bypassCaptcha` rule matches, SHALL get a 302 to the same path instead of reaching `next`. The form SHALL NOT be validated and no cookie SHALL be set. The header SHALL start with `a=captcha,r=unchecked` and have no `m`. An enforcing step that serves captchas SHALL validate the form as it does without observe mode.

#### Scenario: Form posted after the switch
- **WHEN** a visitor opened the captcha page, `bouncerObserveOnly` was then turned on, and the visitor posts the form
- **THEN** the response is a 302 to the same path with no cookie
- **AND** neither the application nor the captcha provider receives the form

#### Scenario: Another leg still enforces captchas
- **WHEN** only AppSec observes, the client has a captcha decision from LAPI, and it posts the captcha form with a valid answer
- **THEN** the form is validated and the response is a 302 with `a=captcha,r=solved` and the gate cookie

#### Scenario: Ordinary form
- **WHEN** a leg observes and a visitor posts a form of the application
- **THEN** the application receives it whole

### Requirement: The AppSec challenge prefix stays closed while AppSec observes
While AppSec observes, no challenge page SHALL be served outside `/crowdsec-internal/challenge/`. Under that prefix, an AppSec answer with action `challenge` SHALL be relayed as when enforcing, without `m`, and a request that nothing answers SHALL get HTTP 404. No request under the prefix that the AppSec step handles SHALL reach `next`. A request whose client address cannot be read does not get to that step ("Errors of the plugin let an observed request through whole").

#### Scenario: Challenge on a page
- **WHEN** AppSec observes and answers `challenge` for `/shop`
- **THEN** the request continues, and the header starts with `a=captcha,r=challenge` and ends with `m=observe` when no other step answers

#### Scenario: Challenge script
- **WHEN** AppSec observes and answers `GET /crowdsec-internal/challenge/challenge.js` with action `challenge` and a body
- **THEN** the client receives that body with `a=captcha,r=challenge` and no `m`

#### Scenario: Other verdict under the prefix
- **WHEN** AppSec observes and answers `ban` for a path under the prefix
- **THEN** the response is HTTP 404 and `next` is not called

### Requirement: Observed verdicts are not drops
An observed verdict SHALL NOT add a dropped request or dropped bytes to the CrowdSec usage metrics. The request SHALL count as processed, as when enforcing.

#### Scenario: Observed ban in the metrics
- **WHEN** LAPI observes and a client with a CrowdSec ban reaches `next`
- **THEN** `processed` goes up by one and `dropped` does not change

### Requirement: A router that observes says so at startup
A router with `bouncerEnabled` and at least one of the five settings on SHALL log one WARN `crowdsec bouncer observe only` with attribute `observed`, the list of what observes: `rules` in global mode, and the legs the router uses. A setting on a leg the router does not use SHALL be named in `notInUse` and SHALL NOT fail startup. When `bouncerRemediationHeadersCustomName` is empty, the WARN SHALL also say that observed verdicts are not reported anywhere.

#### Scenario: Global on a router with two legs
- **WHEN** `bouncerObserveOnly` is `true` on a router that uses LAPI and ModSec
- **THEN** one WARN lists `rules`, `lapi`, and `modsec`

#### Scenario: No header name
- **WHEN** `bouncerLapiObserveOnly` is `true` and `bouncerRemediationHeadersCustomName` is empty
- **THEN** the WARN says that observed verdicts are not reported anywhere

#### Scenario: Setting on a leg that is not used
- **WHEN** `bouncerModsecObserveOnly` is `true` on a router that does not use ModSec
- **THEN** the router starts, and the WARN has `modsec` in `notInUse`

#### Scenario: Disabled bouncer
- **WHEN** `bouncerEnabled` is `false` and `bouncerObserveOnly` is `true`
- **THEN** the WARN is not logged
