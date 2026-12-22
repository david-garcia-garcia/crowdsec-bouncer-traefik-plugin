## ADDED Requirements

### Requirement: AppSec connections are capped and all kept
The AppSec `http.Transport` SHALL set `MaxConnsPerHost`, `MaxIdleConns`, and `MaxIdleConnsPerHost` to `appsecMaxConnections`, so at most that many connections are open at once and every one of them is kept for the next call. A call that finds all of them busy SHALL wait for one within `appsecHttpTimeout`.

#### Scenario: Bursts over the cap reuse the same connections
- **WHEN** `appsecMaxConnections` is 4 and three bursts of 32 concurrent `Query` calls run one after another
- **THEN** every call is answered
- **AND** AppSec sees at most 4 connections opened

#### Scenario: Connections change is a new Client
- **WHEN** a second Open for the same middleware name changes only `appsecMaxConnections`
- **THEN** the second Open returns a different Client incarnation than the first

## MODIFIED Requirements

### Requirement: AppSec is reclaimed by listener identity
When `appsecEnabled` is true, the owning middleware SHALL reclaim an `appsec.Client` with `reclaim.Open` on the process table (30s grace). The reclaim **ownership** key SHALL be derived from the Traefik middleware name plus AppSec scheme, host, path, resolved key, effective body limit (after the non-positive default), `appsecBodyReadTimeout` and `appsecHttpTimeout` as parsed `time.Duration` values, `appsecMaxConnections`, TLS material, and `appsecUnhealthyBackOffPeriodSecs` (the only backoff knob). AppSec instance slot names, `bouncerEnabled`, bounce knobs, LAPI fields, and per-router AppSec failure action MUST NOT be in that key. Two `Open` calls with different middleware names and otherwise identical AppSec knobs SHALL produce two Clients. Two `Open` calls with the same middleware name and identical knobs SHALL Wake the same Client on reload. A change to any keyed AppSec knob SHALL Open a new Client; `AdoptTransport` MUST NOT be the path that applies timeout or TLS changes.

#### Scenario: Two middleware names do not share AppSec
- **WHEN** two owners Open AppSec with different Traefik names and identical URL, key, and body limit
- **THEN** two AppSec Client incarnations exist

#### Scenario: Timeout change is a new Client
- **WHEN** a second Open for the same middleware name changes only `appsecHttpTimeout`
- **THEN** the second Open returns a different Client incarnation than the first

#### Scenario: Backoff knob change is a new Client
- **WHEN** a second Open for the same middleware name changes only `appsecUnhealthyBackOffPeriodSecs`
- **THEN** the second Open returns a different Client incarnation than the first

#### Scenario: Body read timeout change is a new Client
- **WHEN** a second Open for the same middleware name changes only `appsecBodyReadTimeout`
- **THEN** the ownership keys differ
- **AND** the second Open returns a different Client incarnation than the first

#### Scenario: Same name same knobs Wake
- **WHEN** the holder context for an AppSec ownership key is cancelled and a `New` with the same name and knobs runs before grace ends
- **THEN** the same AppSec Client incarnation is returned
