## ADDED Requirements

### Requirement: Relayed AppSec responses default to no-store
When the bouncer relays an AppSec envelope (`Challenge is relayed to the client`), it SHALL set `Cache-Control: no-cache, no-store` on the response before it copies `user_headers`. A `Cache-Control` in `user_headers` SHALL replace that value. The bouncer MUST NOT add other cache directives (`private`, `max-age`, `must-revalidate`, `Pragma`).

#### Scenario: Unknown action with a body gets no-store
- **WHEN** AppSec answers an action other than `allow`, `ban`, `captcha`, or `challenge` with a non-empty `user_body_content` and no `Cache-Control` in `user_headers`
- **THEN** the relayed response carries `Cache-Control: no-cache, no-store`

#### Scenario: AppSec Cache-Control wins
- **WHEN** AppSec answers a `challenge` for `/crowdsec-internal/challenge/fpscanner.js` with `Cache-Control: public, max-age=3600` in `user_headers`
- **THEN** the relayed response carries exactly one `Cache-Control` value, `public, max-age=3600`
