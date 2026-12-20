## MODIFIED Requirements

### Requirement: CI runs Pester and mock as separate jobs
GitHub Actions on pull requests SHALL run `make e2e_mock` in one job and `tests/e2e/real/Test-Integration.ps1` as a matrix of Pester domains `lapi`, `appsec`, `lifecycle`, and `modsec`. Traefik and Crowdsec image tags SHALL match this tree's examples (`traefik:v3.7.11`, `crowdsecurity/crowdsec:v1.8.3`). Each Pester job SHALL boot its own stack. `Assert-PesterDomainPartition` SHALL fail the job when a `*.Tests.ps1` is missing from the partition.

#### Scenario: Pull request runs mock and four Pester domains
- **WHEN** a pull request is opened against this repository
- **THEN** one job runs mock e2e
- **AND** four jobs run the Pester real-stack script (`lapi`, `appsec`, `lifecycle`, `modsec`)

### Requirement: Real stack covers AppSec bot-detection challenge
The Pester suite SHALL boot Crowdsec `v1.8.3` with AppSec bot-detection loaded (`crowdsecurity/appsec-bot-*` or the published 1.8 hub equivalent) in addition to CRS inband. A Traefik route SHALL send `/crowdsec-internal/challenge` through the same AppSec-enabled bouncer middleware, with the service backend on Crowdsec AppSec port 7423 (CRS stays on 7422). Client identity SHALL remain `X-Forwarded-For`. Existing CRS allow/block cases on `/appsec` SHALL remain.

#### Scenario: Challenge is not a silent 403
- **WHEN** bot-detection is loaded and a client without a solved challenge cookie requests the bot-detection route
- **THEN** the response is not a bare operator ban 403 with an empty AppSec body; it carries the AppSec challenge payload (HTML and/or `__crowdsec_challenge` Set-Cookie) or an explicit allow if the engine exempts the client

#### Scenario: CRS inband still blocks SQLi
- **WHEN** AppSec CRS inband is still enabled on `/appsec`
- **THEN** a benign `/appsec` request is allowed and a SQL-injection query string is forbidden

#### Scenario: CRS inband still blocks SQLi in a POST body
- **WHEN** AppSec CRS inband is enabled on `/appsec`
- **AND** the client POSTs a SQL-injection form body
- **THEN** the request is forbidden

#### Scenario: AppSec-only ignores LAPI bans
- **WHEN** `lapiEnabled` is false, `appsecEnabled` is true
- **AND** a LAPI IP ban exists for the client
- **THEN** a benign request is allowed
- **AND** a SQL-injection query string is still forbidden


#### Scenario: Granted challenge cookie follows the client scheme
- **WHEN** a `pre_eval` hook grants `__crowdsec_challenge` on the origin-scheme route and the trusted `X-Forwarded-Proto` is `https`
- **THEN** the relayed `__crowdsec_challenge` cookie carries `Secure`
- **AND** with `X-Forwarded-Proto` `http` it does not
