## Purpose

Relay CrowdSec 1.8 AppSec structured remediations (bot-detection challenge HTML, cookies, and callback) through this Traefik plugin instead of treating every non-200 AppSec status as a silent ban.

## Requirements

### Requirement: Client IP for AppSec is GetRemoteIP
The bouncer SHALL pass the address from `pkg/ip.GetRemoteIP` into `appsec.Client.Query` as today (`X-Crowdsec-Appsec-Ip`). AppSec MUST NOT parse `RemoteAddr` or cookies to invent a second client address.

#### Scenario: Forwarded IP is the AppSec client
- **WHEN** Traefik forwards a trusted `X-Forwarded-For` and AppSec is enabled
- **THEN** the AppSec request includes that address in `X-Crowdsec-Appsec-Ip`

### Requirement: Structured AppSec JSON is parsed on the AppSec client
`appsec.Client.Query` SHALL read a bounded AppSec response body (1 MiB) on HTTP 200 and HTTP 403 and, when that body is JSON with a non-empty `action`, return that structured result together with a nil error. Fields SHALL be `action`, `http_status`, `user_body_content`, `user_cookies`, and `user_headers`. An empty body, invalid JSON, or JSON without `action` on HTTP 200 SHALL pass (nil error; the result is an allow action). HTTP 500 and every other listener status SHALL honor `bouncerAppsecFailureAction` (`passthrough` | `ban` | `captcha`) instead of `FailureBlock` / `UnreachableBlock`, including when the body is JSON with a non-empty `action`. A transport failure with no HTTP response SHALL honor that action too. HTTP 403 with an empty body or invalid JSON SHALL stay fail-closed ban. The response body SHALL be drained so the AppSec HTTP client can reuse the connection. Allow or empty 200 MUST NOT call `next` when the URL path has prefix `/crowdsec-internal/challenge/` (`Unanswered AppSec challenge-prefix paths terminate`).

#### Scenario: Allow JSON passes
- **WHEN** AppSec returns HTTP 200 with `{"action":"allow"}`
- **AND** the URL path is not under `/crowdsec-internal/challenge/`
- **THEN** `Query` returns a nil error and the request proceeds to `next`

#### Scenario: Empty 200 still passes
- **WHEN** AppSec returns HTTP 200 with an empty body
- **AND** the URL path is not under `/crowdsec-internal/challenge/`
- **THEN** `Query` returns a nil error and the request proceeds to `next`

#### Scenario: HTTP 401 passthrough allows
- **WHEN** AppSec returns HTTP 401 with no parseable JSON `action` and `bouncerAppsecFailureAction` is `passthrough`
- **AND** the URL path is not under `/crowdsec-internal/challenge/`
- **THEN** `Query` returns a nil error and the request proceeds to `next`

### Requirement: Challenge is relayed to the client
When the structured `action` is `challenge` with non-empty `user_body_content`, or is not empty, `allow`, `ban`, `captcha`, or `challenge` and has non-empty `user_body_content`, the bouncer SHALL write `http_status`, `user_headers`, `user_cookies` (as `Set-Cookie`), and `user_body_content` to the client and MUST NOT call `next`. `http_status` of zero SHALL be treated as 200. `http_status` outside 100–999 SHALL fall back to `bouncerRemediationStatusCode`. Missing `Content-Type` SHALL fall back to `banTemplateContentType` when that is set. When `bouncerRemediationHeadersCustomName` is configured, a `challenge` action with non-empty `user_body_content` SHALL set that header to `a=captcha,r=challenge`. Any other relayed action SHALL set that header to `a=<action>,r=appsec`, where the AppSec action is serialized like every value of that header (`core_plugin_middleware_bouncer`): trimmed, with controls, DEL and non-ASCII dropped, and quoted when it is not a Structured Fields token. `allow`, empty, and `captcha` MUST NOT reach relay. A relay whose request path is under `/crowdsec-internal/challenge/` MUST NOT increment `dropped` (unit `request` or unit `byte`). A relay on any other path SHALL increment `dropped` once (request and bytes). Bans and captcha-gate remediations are not this relay and stay counted as today. A `challenge` action with empty `user_body_content` SHALL ban instead of writing an empty page, and when the header name is configured the value SHALL be `a=ban,r=appsec-challenge-empty`. An action other than `allow`, `ban`, `captcha`, or `challenge` with empty `user_body_content` SHALL ban with the operator ban page (template reason `APPSEC`, metrics origin `appsec`) instead of writing an empty page, and when the header name is configured the value SHALL be `a=ban,r=appsec-action-empty`. `user_headers` of the same name SHALL replace any existing header of that name on the writer (MUST NOT append a second value). Hop-by-hop names and `Set-Cookie` in `user_headers` SHALL be skipped. Each `user_cookies` entry SHALL be written as its own `Set-Cookie` header (MUST NOT join entries with commas). When the inbound-request scheme is `https` and an entry has no `Secure` attribute, the bouncer SHALL append `; Secure` to that entry, whatever CrowdSec version answered. An entry has the attribute when a `;`-separated segment after the first, trimmed and cut at its first `=`, equals `Secure` case-insensitively; text inside the cookie value or another attribute's value MUST NOT count. The bouncer MUST NOT add a second `Secure`, MUST NOT remove `Secure` under `http`, and MUST NOT rewrite any other part of an entry. An empty entry SHALL be written unchanged.

#### Scenario: Challenge HTML and cookie are served
- **WHEN** AppSec returns a parseable `action` `challenge` with `http_status` 200, HTML body, Content-Type, and a `__crowdsec_challenge` cookie
- **THEN** the client receives that status, headers, cookie, and body, and the backend is not called

#### Scenario: Challenge header is a=captcha,r=challenge
- **WHEN** AppSec returns a parseable `action` `challenge` with non-empty `user_body_content`
- **AND** `bouncerRemediationHeadersCustomName` is `X-Remediation`
- **THEN** the response header `X-Remediation` is `a=captcha,r=challenge`

#### Scenario: Empty challenge body is a ban
- **WHEN** AppSec returns `action` `challenge` and `user_body_content` is empty
- **THEN** the client is forbidden with the operator ban page

#### Scenario: Empty challenge body header is a=ban,r=appsec-challenge-empty
- **WHEN** AppSec returns `action` `challenge` and `user_body_content` is empty
- **AND** `bouncerRemediationHeadersCustomName` is `X-Remediation`
- **THEN** the response header `X-Remediation` is `a=ban,r=appsec-challenge-empty`

#### Scenario: Unknown AppSec action header is action:appsec
- **WHEN** AppSec returns a parseable `action` other than `allow`, `ban`, `captcha`, or `challenge` with non-empty `user_body_content`
- **AND** `bouncerRemediationHeadersCustomName` is `X-Remediation`
- **THEN** the client receives that body
- **AND** the response header `X-Remediation` is `a=<that action>,r=appsec`

#### Scenario: Unknown AppSec action without a body is a ban
- **WHEN** AppSec returns `{"action":"tarpit","http_status":403}` with no `user_body_content`
- **AND** `bouncerRemediationHeadersCustomName` is `X-Remediation`
- **THEN** the client receives the operator ban page with `bouncerRemediationStatusCode`
- **AND** the response header `X-Remediation` is `a=ban,r=appsec-action-empty`
- **AND** the backend is not called

#### Scenario: Missing http_status defaults to 200
- **WHEN** a challenge envelope omits `http_status` or sets it to 0
- **THEN** the client status is 200

#### Scenario: Out-of-range status is clamped
- **WHEN** the structured response has `http_status` 42
- **THEN** the client status is `bouncerRemediationStatusCode` and the process does not panic

#### Scenario: AppSec CSP replaces existing CSP
- **WHEN** the response writer already has `Content-Security-Policy` and AppSec returns a challenge with a `Content-Security-Policy` in `user_headers`
- **THEN** the client has exactly one `Content-Security-Policy` equal to the AppSec value

#### Scenario: Each user_cookies value is its own Set-Cookie
- **WHEN** AppSec returns a challenge with two `user_cookies` values
- **THEN** the client has two `Set-Cookie` headers, one per value

#### Scenario: Challenge page increments dropped once
- **WHEN** AppSec returns a parseable `action` `challenge` with non-empty `user_body_content`
- **AND** the request path is `/protected`
- **THEN** usage-metrics `dropped` / `request` for origin `appsec` increments by 1

#### Scenario: Challenge callback does not increment dropped
- **WHEN** AppSec returns a parseable `action` `challenge` with non-empty `user_body_content`
- **AND** the request path is `/crowdsec-internal/challenge/submit`
- **THEN** usage-metrics `dropped` / `request` for origin `appsec` does not increment

#### Scenario: Relayed cookie gets Secure under https
- **WHEN** AppSec returns a challenge whose `user_cookies` holds `__crowdsec_challenge=abc; Path=/; HttpOnly; SameSite=Lax`
- **AND** the inbound-request scheme is `https`
- **THEN** the client receives `Set-Cookie: __crowdsec_challenge=abc; Path=/; HttpOnly; SameSite=Lax; Secure`

#### Scenario: Relayed cookie is unchanged under http
- **WHEN** AppSec returns a challenge whose `user_cookies` holds `__crowdsec_challenge=abc; Path=/; HttpOnly`
- **AND** the inbound-request scheme is `http`
- **THEN** the client receives that cookie unchanged, without `Secure`

#### Scenario: Existing Secure is not doubled
- **WHEN** AppSec returns a challenge whose `user_cookies` holds `__crowdsec_challenge=abc; Path=/; secure`
- **AND** the inbound-request scheme is `https`
- **THEN** the client receives that cookie unchanged, with exactly one `Secure` attribute

#### Scenario: Secure inside a value is not the attribute
- **WHEN** AppSec returns a challenge whose `user_cookies` holds `v=Secure; Path=/Secure`
- **AND** the inbound-request scheme is `https`
- **THEN** the client receives `Set-Cookie: v=Secure; Path=/Secure; Secure`

#### Scenario: Secure is kept under http
- **WHEN** AppSec returns a challenge whose `user_cookies` holds `__crowdsec_challenge=abc; Path=/; SameSite=None; Secure`
- **AND** the inbound-request scheme is `http`
- **THEN** the client receives that cookie unchanged

### Requirement: Structured ban keeps the operator ban template
When the structured `action` is `ban`, the bouncer SHALL use the existing `handleBanServeHTTP` path (operator `banTemplate` / remediation status) and MUST NOT write `user_body_content` as the ban page. The remediation custom header, when configured, SHALL be set to `a=ban,r=appsec`. The client status SHALL be the structured `http_status` when it is from 200 to 599 (CrowdSec default 403, 429 for `RateLimit()`, or the `SetReturnCode()` / `user_blocked_http_code` value), whatever `bouncerRemediationStatusCode` is. A zero, missing, or out-of-range `http_status` SHALL use `bouncerRemediationStatusCode`. A 204 or 304 status SHALL be written without the ban template body.

#### Scenario: AppSec ban uses banTemplate
- **WHEN** AppSec returns `{"action":"ban","http_status":403,"user_body_content":"appsec default page"}` and a ban template is configured
- **THEN** the client body is the ban template, not `appsec default page`

#### Scenario: AppSec ban header is a=ban,r=appsec
- **WHEN** AppSec returns `{"action":"ban"}`
- **AND** `bouncerRemediationHeadersCustomName` is `X-Remediation`
- **THEN** the response header `X-Remediation` is `a=ban,r=appsec`

#### Scenario: AppSec rate-limit ban keeps 429
- **WHEN** AppSec returns `{"action":"ban","http_status":429}` and a ban template is configured
- **THEN** the client status is 429 and the body is the ban template
- **AND** a configured `bouncerRemediationStatusCode` of 503 does not change the 429

#### Scenario: AppSec ban keeps a custom status
- **WHEN** AppSec returns `{"action":"ban","http_status":418}` and a ban template is configured
- **THEN** the client status is 418 and the body is the ban template
- **AND** a configured `bouncerRemediationStatusCode` does not change the 418

#### Scenario: AppSec default 403 wins over the remediation status
- **WHEN** AppSec returns `{"action":"ban","http_status":403}`
- **AND** `bouncerRemediationStatusCode` is 503
- **THEN** the client status is 403

#### Scenario: Invalid AppSec ban status uses the remediation status
- **WHEN** AppSec returns `{"action":"ban"}`, or `http_status` 99, 199, or 600
- **THEN** the client status is `bouncerRemediationStatusCode`

#### Scenario: AppSec ban with a bodyless status has no ban page
- **WHEN** AppSec returns `{"action":"ban","http_status":204}` and a ban template is configured
- **THEN** the client status is 204 and the body is empty

### Requirement: Legacy non-JSON AppSec 403 still bans
When AppSec returns a non-200 status and the body is empty or not a structured action, the bouncer SHALL ban as today (`handleBanServeHTTP` with `ReasonAPPSEC`).

#### Scenario: Empty 403 is a ban
- **WHEN** AppSec returns HTTP 403 with an empty body
- **THEN** the client is forbidden with the operator ban page and `next` is not called

### Requirement: No new plugin option for bot-detection
Bot-detection SHALL work with existing `appsecEnabled` (and the existing AppSec host/key/TLS knobs). The plugin MUST NOT add a dedicated bot-detection config key.

#### Scenario: AppSec enabled is enough
- **WHEN** `appsecEnabled` is true and AppSec returns a challenge
- **THEN** the plugin relays it without a new middleware field

### Requirement: AppSec captcha verdict uses the router captcha gate
An AppSec `captcha` verdict SHALL be remediated as captcha kind through the same captcha gate that serves a CrowdSec captcha decision, with metrics origin `appsec`, header reason `appsec`, and downgrade template reason `APPSEC`. The bouncer MUST NOT write the envelope's `http_status`, `user_headers`, `user_cookies`, or `user_body_content`. When a captcha action rule matched the request, the rule's captcha gate SHALL serve it instead.

#### Scenario: Captcha JSON is parsed
- **WHEN** AppSec returns HTTP 403 with `{"action":"captcha","http_status":403}`
- **THEN** `Query` returns a nil error and a result whose `action` is `captcha` and `http_status` is 403

#### Scenario: Unsolved visitor gets the router captcha page
- **WHEN** AppSec returns `{"action":"captcha","http_status":403}`
- **AND** this router has a subscribed, published, Valid captcha client
- **AND** the request has no valid gate cookie
- **THEN** the client receives the router's captcha challenge page
- **AND** the backend is not called
- **AND** the response header `X-Remediation` is `a=captcha,r=appsec` when that header name is configured
- **AND** one dropped request is counted with origin `appsec` and remediation `captcha`

#### Scenario: Solved visitor continues to the backend
- **WHEN** AppSec returns `{"action":"captcha","http_status":403}`
- **AND** the request carries a valid gate cookie and no challenge marker
- **THEN** the request reaches the backend

#### Scenario: Router without captcha bans
- **WHEN** AppSec returns `{"action":"captcha","http_status":403}`
- **AND** this router did not subscribe to captcha
- **THEN** the client receives the operator ban page
- **AND** the response header `X-Remediation` is `a=ban,r=captcha-downgrade` when that header name is configured

#### Scenario: Captcha action rule serves its own gate
- **WHEN** a captcha action rule named `login` matched the request
- **AND** AppSec returns `{"action":"captcha","http_status":403}`
- **AND** the request has no valid gate cookie
- **THEN** the client receives the captcha challenge page with header `a=captcha,r=rules`

### Requirement: Challenge-marker POST let through by AppSec stays on the captcha gate
When the AppSec leg (a verdict, or failure action `passthrough`) did not write a response for a request with no matching captcha action rule and no AppSec skip, a POST carrying challenge marker `crowdsec_captcha_challenge=v1` SHALL go to the router captcha gate (metrics origin `appsec`) instead of `next`, provided this router has a subscribed, published, Valid captcha client. Every other request SHALL reach `next` as before, with its body unchanged.

#### Scenario: Captcha solve allowed by AppSec is validated
- **WHEN** AppSec allows a POST that carries `crowdsec_captcha_challenge=v1` and a valid provider token
- **AND** the request has no valid gate cookie
- **THEN** the response is `302 Found` to the same URL with a new gate cookie
- **AND** the backend is not called

#### Scenario: Leftover challenge form allowed by AppSec is redirected
- **WHEN** AppSec allows a POST that carries `crowdsec_captcha_challenge=v1`
- **AND** the request has a valid gate cookie
- **THEN** the response is `302 Found` to the same URL
- **AND** the backend is not called

#### Scenario: Ordinary POST allowed by AppSec reaches the backend
- **WHEN** AppSec allows a POST that does not carry the challenge marker
- **THEN** the backend receives the POST with its body unchanged

#### Scenario: Router without captcha forwards the marker POST
- **WHEN** AppSec allows a POST that carries `crowdsec_captcha_challenge=v1`
- **AND** this router did not subscribe to captcha
- **THEN** the backend receives the POST

### Requirement: Unanswered AppSec challenge-prefix paths terminate
When AppSec is in use for this request (the bouncer subscribed to AppSec; an action rule cannot skip AppSec on this prefix, see "Action rules cannot skip AppSec on the challenge prefix") and the URL path has prefix `/crowdsec-internal/challenge/`, and neither AppSec nor the router captcha gate wrote a response, the bouncer SHALL write HTTP 404 and MUST NOT call `next`. A challenge, captcha, or ban envelope for that path SHALL still be written as today. Paths outside that prefix SHALL keep allow → `next`. Trusted IPs that already skip the bouncer before AppSec SHALL stay skipped. The bouncer MUST NOT add a new trusted-IP exception.

#### Scenario: AppSec allow on custom.js is 404
- **WHEN** AppSec is in use
- **AND** AppSec returns HTTP 200 with `{"action":"allow"}` for `GET /crowdsec-internal/challenge/custom.js`
- **THEN** the client status is 404
- **AND** `next` is not called

#### Scenario: Normal allow still calls next
- **WHEN** AppSec is in use
- **AND** AppSec returns HTTP 200 with `{"action":"allow"}` for a path outside `/crowdsec-internal/challenge/`
- **THEN** `next` is called

#### Scenario: Challenge envelope still relays
- **WHEN** AppSec returns a parseable `action` `challenge` with non-empty `user_body_content` for a path under `/crowdsec-internal/challenge/`
- **THEN** the client receives that envelope
- **AND** `next` is not called

#### Scenario: Captcha-form POST the gate passes on a challenge path is 404
- **WHEN** AppSec allows a POST carrying `crowdsec_captcha_challenge=v1` to a path under `/crowdsec-internal/challenge/`
- **AND** the router captcha gate does not write a response for it (no usable captcha, or the path is a widget asset)
- **THEN** the client status is 404
- **AND** `next` is not called

#### Scenario: Solved captcha action rule on a challenge path is 404
- **WHEN** a captcha action rule matches a path under `/crowdsec-internal/challenge/`
- **AND** AppSec allows the request and the visitor already holds a valid captcha gate cookie
- **THEN** the client status is 404
- **AND** `next` is not called

### Requirement: Action rules cannot skip AppSec on the challenge prefix
When a matching `bypass` or `bypassAppsec` action rule would skip AppSec and the URL path has prefix `/crowdsec-internal/challenge/`, the bouncer SHALL NOT skip AppSec for that request: CrowdSec, not the site, owns that prefix, and the challenge cannot be solved unless AppSec answers its scripts and submit. A LAPI skip from the same rows SHALL stay. The bouncer SHALL log TRACE `foldActionRules` with attr `challengePathKeepsAppsec`. Upstream: https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/393, https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/413.

#### Scenario: Static-asset bypass rule still queries AppSec for a challenge script
- **WHEN** `bouncerActionRules` contains `{name: static, path: "\.js$", action: [bypass]}`
- **AND** the request is `GET /crowdsec-internal/challenge/fpscanner.js`
- **THEN** AppSec `Query` runs for that request
- **AND** the LAPI leg is still skipped

#### Scenario: Bypass rule on an allowed challenge path is 404
- **WHEN** `bouncerActionRules` contains `{name: appsec, path: "^/crowdsec-internal/challenge/", action: [bypassAppsec]}`
- **AND** AppSec returns HTTP 200 with `{"action":"allow"}` for `GET /crowdsec-internal/challenge/custom.js`
- **THEN** the client status is 404
- **AND** `next` is not called

### Requirement: Relayed AppSec responses default to no-store
When the bouncer relays an AppSec envelope (`Challenge is relayed to the client`), it SHALL set `Cache-Control: no-cache, no-store` on the response before it copies `user_headers`. A `Cache-Control` in `user_headers` SHALL replace that value. The bouncer MUST NOT add other cache directives (`private`, `max-age`, `must-revalidate`, `Pragma`).

#### Scenario: Unknown action with a body gets no-store
- **WHEN** AppSec answers an action other than `allow`, `ban`, `captcha`, or `challenge` with a non-empty `user_body_content` and no `Cache-Control` in `user_headers`
- **THEN** the relayed response carries `Cache-Control: no-cache, no-store`

#### Scenario: AppSec Cache-Control wins
- **WHEN** AppSec answers a `challenge` for `/crowdsec-internal/challenge/fpscanner.js` with `Cache-Control: public, max-age=3600` in `user_headers`
- **THEN** the relayed response carries exactly one `Cache-Control` value, `public, max-age=3600`
