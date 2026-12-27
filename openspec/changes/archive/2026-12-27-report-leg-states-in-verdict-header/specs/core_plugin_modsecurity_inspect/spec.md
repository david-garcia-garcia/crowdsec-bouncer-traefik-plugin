# Spec Delta

## MODIFIED Requirements

### Requirement: Failure action applies when the sidecar gives no verdict
Per-router `bouncerModsecFailureAction` SHALL be `passthrough` (default, call `next`), `ban`, or `captcha`, validated like `bouncerLapiFailureAction` and `bouncerAppsecFailureAction` (`captcha` needs a captcha instance name). Empty SHALL be `passthrough` (`configuration.EffectiveModsecFailureAction`). It SHALL apply to `ErrUnavailable` and to a missing subscribed ModSec client. `ban` SHALL write the operator ban template with `bouncerRemediationStatusCode`, RemediationReason `MODSEC`, header `a=ban,r=modsec-failure`, and usage-metrics origin `plugin:modsec_failure`. `captcha` SHALL serve this router's captcha gate with header `a=captcha,r=modsec-failure` and the same origin; with no usable captcha client it SHALL ban with RemediationReason `MODSEC` and header `a=ban,r=captcha-downgrade`. It MUST NOT apply to a copied 3xx/4xx, HTTP 413, a gate skip, a client-body error, or an expired body read deadline (`core_plugin_middleware_bouncer`). An inbound cancel before or during the sidecar hop SHALL be `wafhop.ErrClientDisconnected`: nothing written by ModSec, no gate Record, no failure action, no `next` (`core_plugin_wafhop_shared-request`).

#### Scenario: Default passthrough on sidecar 5xx
- **WHEN** `bouncerModsecFailureAction` is omitted and the sidecar returns HTTP 500
- **THEN** the request proceeds to `next`
- **AND** no remediation header is set while `bouncerRemediationHeadersLegStates` is off

#### Scenario: Ban on sidecar 5xx
- **WHEN** `bouncerModsecFailureAction` is `ban` and the sidecar returns HTTP 500
- **THEN** the response is the ban template with reason `MODSEC` and `a=ban,r=modsec-failure`
- **AND** `next` is not called

#### Scenario: Captcha on an unreachable sidecar
- **WHEN** `bouncerModsecFailureAction` is `captcha` and the sidecar is unreachable
- **THEN** the router's captcha page is served with `a=captcha,r=modsec-failure`

#### Scenario: Missing client applies the failure action
- **WHEN** the router subscribes to ModSec and no ModSec client is published
- **AND** `bouncerModsecFailureAction` is `ban`
- **THEN** the response is the ban template with `a=ban,r=modsec-failure`

#### Scenario: Inbound cancel is client disconnected
- **WHEN** the inbound context is canceled before the sidecar hop or, with `modsecQueueEnabled`, while the call waits for a connection, or the hop fails after it was canceled
- **THEN** ModSec writes nothing and the bouncer answers client disconnected (HTTP 499)
- **AND** the gate is not Recorded
- **AND** `next` is not called

#### Scenario: Passthrough does not let a stalled body through
- **WHEN** `bouncerModsecFailureAction` is `passthrough`
- **AND** a body without Content-Length does not arrive within `modsecBodyReadTimeout`
- **THEN** the response is HTTP 400 with `a=error,r=body-read-timeout`
- **AND** `next` is not called

### Requirement: Gate skip answers with the ModSec backoff action
When the Client holds a Gate, `Inspect` SHALL `Admit` after the body is read and checked against the limit, and before the sidecar hop. A denied admission SHALL return `ErrGateSkip` without a Report and without a sidecar call. The body is read before admission whether or not the Gate is backing off, so a body read error or `wafhop.ErrBodyReadTimeout` is returned as such, never as `ErrGateSkip`. A usable inspect (2xx or copied 3xx/4xx) SHALL Report success; a transport error or sidecar 5xx SHALL Report failure.

#### Scenario: After the trip the default skip continues
- **WHEN** `bouncerModsecFailureAction` is `ban` and the sidecar fails 5 times in a row
- **AND** `bouncerModsecBackOffAction` is omitted
- **THEN** those 5 requests answer `a=ban,r=modsec-failure`
- **AND** the next request does not call the sidecar and reaches `next`, with no remediation header while `bouncerRemediationHeadersLegStates` is off

#### Scenario: Body limit still applies after the trip
- **WHEN** the Gate is skipping
- **AND** a POST body exceeds `modsecBodyLimit`
- **THEN** the response is HTTP 413

### Requirement: ModSec gate skip uses bouncerModsecBackOffAction
On `ErrGateSkip` the router SHALL apply its own `bouncerModsecBackOffAction` and MUST NOT apply `bouncerModsecFailureAction`. `passthrough` (default; empty means `passthrough`) SHALL call `next`. `ban` SHALL write the ban template with RemediationReason `MODSEC` and header `a=ban,r=modsec-backoff`. `captcha` SHALL serve this router's captcha gate with `a=captcha,r=modsec-backoff`. Both SHALL count under origin `plugin:modsec_failure`.

#### Scenario: Backoff action ban
- **WHEN** the ModSec Gate denies admission and `bouncerModsecBackOffAction` is `ban`
- **THEN** the response is the ban template with reason `MODSEC` and `a=ban,r=modsec-backoff`
- **AND** the sidecar is not called
- **AND** `next` is not called

#### Scenario: Backoff action captcha
- **WHEN** the ModSec Gate denies admission, `bouncerModsecBackOffAction` is `captcha`, and the router has a usable captcha client
- **THEN** the router's captcha page is served with `a=captcha,r=modsec-backoff`

#### Scenario: Failure action does not decide a skip
- **WHEN** the ModSec Gate denies admission, `bouncerModsecFailureAction` is `ban`, and `bouncerModsecBackOffAction` is `passthrough`
- **THEN** the request reaches `next`, with no remediation header while `bouncerRemediationHeadersLegStates` is off
