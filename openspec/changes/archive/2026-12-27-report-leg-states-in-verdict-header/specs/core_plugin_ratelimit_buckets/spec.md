# Spec Delta

## MODIFIED Requirements

### Requirement: The captcha page's own requests are not charged
When the subscribing router has a usable captcha client, a request for one of that captcha's same-origin widget assets (custom provider) SHALL skip every bucket: none is charged, none answers, and the failure action does not apply. A request that carries the challenge-form marker `crowdsec_captcha_challenge=v1` SHALL skip every bucket in the same way only when the router's captcha gate answers it for the rate limit: the router has a usable captcha client, the bound policy can answer with a captcha (a `captcha` bucket, or `rateLimitFailureAction: captcha`), and no `bypassCaptcha` action rule matched. Every other marker request SHALL be charged like any other request. On a router without a usable captcha client widget-asset requests SHALL be charged like any other. The request that follows a solve SHALL be charged like any other. The policy and `bypassCaptcha` checks SHALL come before the request body is read for the marker, so a router whose policy has no captcha answer does not read POST bodies in this step.

A widget asset SHALL continue to the AppSec step. A challenge-form POST that skips the buckets SHALL be answered by the router's captcha gate: a valid answer gets the 302 solved redirect with header `a=captcha,r=solved` and the gate cookie; any other answer gets the challenge page again with header `a=captcha,r=ratelimit` (no `b`: no bucket answered) and one `captcha` drop under origin `plugin:ratelimit`. With `bouncerRemediationHeadersLegStates` on, both values carry the leg members (`core_plugin_middleware_bouncer`). This holds whether or not the router also subscribes to AppSec.

#### Scenario: Verification POST is not charged
- **WHEN** a client whose `captcha` and `ratelimit` buckets are both over their limits posts the challenge form with the marker
- **THEN** no bucket counter moves
- **AND** the request is not answered by a bucket

#### Scenario: Verification POST solves the challenge without AppSec
- **WHEN** a router with a usable captcha and no AppSec subscription served the challenge for `per-ip-soft`
- **AND** the client posts the challenge form with the marker and a valid answer
- **THEN** the response is 302 with header `a=captcha,r=solved` and the gate cookie
- **AND** the form does not reach the application and no bucket counter moves

#### Scenario: Verification POST with a wrong answer gets the challenge again
- **WHEN** the client posts the challenge form with the marker and an answer the provider rejects
- **THEN** the response is the challenge page with header `a=captcha,r=ratelimit`
- **AND** usage metrics count one `captcha` drop under origin `plugin:ratelimit`

#### Scenario: Marker POST on a policy without a captcha answer is charged
- **WHEN** the bound policy has only `ratelimit` and `log` buckets and failure action `passthrough`
- **AND** a client over a `ratelimit` bucket's limit posts a form with the marker on a router with a usable captcha and no AppSec subscription
- **THEN** every matching bucket is charged
- **AND** the response is the `ratelimit` answer with header `a=ban,r=ratelimit,b=<bucket>`, and the form does not reach the application

#### Scenario: Marker POST matching a bypassCaptcha rule is charged
- **WHEN** the bound policy has a `captcha` bucket and a `ratelimit` bucket, and a `bypassCaptcha` action rule matches the POST
- **AND** a client over the `ratelimit` bucket's limit posts a form with the marker on a router with a usable captcha
- **THEN** every matching bucket is charged
- **AND** the response is the `ratelimit` answer with header `a=ban,r=ratelimit,b=<bucket>`

#### Scenario: Marker POST no gate answers leaves its body unread
- **WHEN** the bound policy has no captcha answer, or a `bypassCaptcha` action rule matches
- **AND** a POST with the marker reaches the rate-limit step on a router with a usable captcha
- **THEN** the rate-limit step does not read the request body

#### Scenario: Widget asset is not charged
- **WHEN** the router's captcha uses the custom provider and a client fetches one of its widget asset paths
- **THEN** no bucket counter moves

#### Scenario: Marker on a router without a captcha is charged
- **WHEN** the subscribing router has no captcha instance name and a request carries the challenge-form marker
- **THEN** every matching bucket is charged
