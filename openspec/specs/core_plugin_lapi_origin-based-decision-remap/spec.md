## Purpose

Maps selected LAPI decision types to a weaker kind at Bouncer apply using public Config `OriginBasedDecisionRemap` and `MetricsOrigin`, including per-list `lists:<name>` matching. LAPI and the DecisionStore keep the original kind.

## Requirements

### Requirement: Empty OriginBasedDecisionRemap leaves kinds unchanged
Public Config `OriginBasedDecisionRemap` (`json:"originBasedDecisionRemap"`) SHALL default to empty. When the Bouncer table is empty, a LAPI decision type `ban` SHALL store and apply as kind `t` (`BannedValue`) and type `captcha` SHALL store and apply as kind `c` (`CaptchaValue`). `ValidateParams` MUST NOT reject unknown origin tokens and MUST NOT require `captchaProvider` for this table. Blank origin keys SHALL be dropped when copied onto the Bouncer.

#### Scenario: Default config still bans CAPI
- **WHEN** `originBasedDecisionRemap` is empty or omitted and LAPI returns type `ban` origin `CAPI`
- **THEN** the stored kind is ban (`t`)
- **AND** ServeHTTP remediates as ban

### Requirement: Origin remap is one hop at Bouncer apply
`lapi.Client` stream Put, stream Range upsert, live/none query, and live cache SHALL store `ban` as kind `t` (`BannedValue`) and `captcha` as kind `c` (`CaptchaValue`). A LAPI type that is neither `ban` nor `captcha` SHALL store as `lapiRemediationFallback` decides (`core_plugin_lapi_remediation-fallback`; default ban, `t`). `RemediationValue` MUST still return empty for those unknown types so origin remap and other callers can treat empty as not a remediation code. The match key at apply SHALL be `MetricsOrigin` of the looked-up decision. A second edge on the same origin MUST NOT apply to the result of the first. An unknown type stored by the fallback SHALL follow the edges of the kind it was stored as. An unknown type SHALL be logged at TRACE with message stem `handleStreamCache:unknownType` and MUST NOT be logged at Info or Debug, whatever the fallback.

Allowed edges SHALL be weaken-only: `ban` to `captcha` or `pass`; `captcha` to `pass`. `pass` SHALL apply as no LAPI remediation (`NoBannedValue`) and then AppSec/next. `ValidateParams` MUST reject any other from/to pair.

#### Scenario: CAPI ban stores ban and applies captcha
- **WHEN** `originBasedDecisionRemap` is `{CAPI: {ban: captcha}}` and a stream `ban` has origin `CAPI`
- **THEN** the Ip slot kind is ban (`t`)
- **AND** ServeHTTP remediates as captcha (`c`)

#### Scenario: Unlisted origin stays ban
- **WHEN** `originBasedDecisionRemap` is `{CAPI: {ban: captcha}, lists: {ban: captcha}}` and a `ban` has origin `cscli`
- **THEN** the stored kind is ban (`t`)
- **AND** ServeHTTP remediates as ban

#### Scenario: Captcha pass keeps the stored captcha
- **WHEN** `originBasedDecisionRemap` is `{crowdsec: {captcha: pass}}` and a stream `captcha` has origin `crowdsec`
- **THEN** the Ip slot kind is captcha (`c`)
- **AND** ServeHTTP does not serve a captcha page
- **AND** AppSec/next still run

#### Scenario: Ban plus captcha pass on the same origin does not chain
- **WHEN** `originBasedDecisionRemap` is `{CAPI: {ban: captcha, captcha: pass}}` and the stored kind is ban (`t`) origin `CAPI`
- **THEN** ServeHTTP remediates as captcha (`c`)

#### Scenario: Invalid edge fails validation
- **WHEN** `originBasedDecisionRemap` is `{CAPI: {captcha: ban}}`
- **THEN** `ValidateParams` returns an error

#### Scenario: Stream challenge stores ban
- **WHEN** `lapiRemediationFallback` is omitted and a stream New Ip decision has type `challenge`
- **THEN** the Ip slot kind is ban (`t`)

#### Scenario: Stream Range unknown type stores ban
- **WHEN** `lapiRemediationFallback` is omitted and a stream New Range decision has type `throttle` and a non-empty CIDR
- **THEN** Range membership remediates that CIDR as ban (`t`)

#### Scenario: Unknown type logs at TRACE
- **WHEN** LAPI ingest maps a type that is neither `ban` nor `captcha`
- **THEN** a TRACE record message is `handleStreamCache:unknownType`
- **AND** no Info or Debug record uses that stem for that item

#### Scenario: Unknown type stored as captcha follows captcha edges
- **WHEN** `lapiRemediationFallback` is `captcha`, `originBasedDecisionRemap` is `{crowdsec: {captcha: pass}}`, and a stream `throttle` has origin `crowdsec`
- **THEN** the Ip slot kind is captcha (`c`)
- **AND** ServeHTTP does not serve a captcha page

### Requirement: lists matches every list; lists:name matches one list
Config key `lists` SHALL match metrics origin `lists` and any origin with prefix `lists:`. Config key `lists:<name>` SHALL match only that exact metrics origin and SHALL win over a `lists` key. Other keys SHALL be exact equality. Match SHALL be case-sensitive.

#### Scenario: One list remaps
- **WHEN** `originBasedDecisionRemap` is `{lists:firehol_level1: {ban: captcha}}` and a stored `ban` has origin `lists:firehol_level1`
- **THEN** ServeHTTP remediates as captcha (`c`)

#### Scenario: Other list stays ban
- **WHEN** the same config and a stored `ban` has origin `lists:tor-exit`
- **THEN** ServeHTTP remediates as ban

#### Scenario: Bare lists key remaps every list
- **WHEN** `originBasedDecisionRemap` is `{lists: {ban: captcha}}` and a stored `ban` has origin `lists:tor-exit`
- **THEN** ServeHTTP remediates as captcha (`c`)

### Requirement: Live strongest pick uses LAPI type
`queryLiveDecisions` SHALL pick among LAPI decisions using the ingest kind: the first decision whose ingest kind is ban wins, else the first whose ingest kind is captcha. The ingest kind of a type that is neither `ban` nor `captcha` SHALL follow `lapiRemediationFallback` (`core_plugin_lapi_remediation-fallback`; default ban), and a type that fallback does not store MUST NOT be picked. An empty decision list SHALL be no-remediation. It MUST NOT apply `OriginBasedDecisionRemap` when picking or when writing the live cache.

#### Scenario: First live ban is cached as ban
- **WHEN** live returns a CAPI `ban` then a `crowdsec` `ban`
- **THEN** the cached kind is ban (`t`) from the CAPI decision

#### Scenario: Live challenge is ban
- **WHEN** `lapiRemediationFallback` is omitted and live returns one decision of type `challenge`
- **THEN** the result kind is ban (`t`)

#### Scenario: Empty live list is no-remediation
- **WHEN** live returns an empty decision list
- **THEN** the result kind is no-remediation (`f`)

#### Scenario: Unknown type outranks captcha
- **WHEN** `lapiRemediationFallback` is omitted and live returns type `throttle` then type `captcha`
- **THEN** the result kind is ban (`t`) from the `throttle` decision

### Requirement: OriginBasedDecisionRemap is per Bouncer
`bouncer.New` SHALL copy `OriginBasedDecisionRemap` onto that Bouncer. The table MUST NOT appear in stream `SessionKey` or live/none `Key`. Two Bouncers sharing one Client MAY disagree. Stream apply MUST NOT use the first `New` table.

#### Scenario: Two routers disagree
- **WHEN** two stream `New` calls share LAPI URL, key, and Redis and disagree only on `originBasedDecisionRemap`
- **THEN** they reuse one Client and one Store
- **AND** each Bouncer applies its own table at ServeHTTP

### Requirement: A ban-to-captcha edge does not apply on a captcha-bypass request
When the action rules set a captcha-bypass flag for the request (`core_plugin_middleware_bouncer`, "bypassCaptcha lets a request through where a captcha would be served"), an edge `ban: captcha` MUST NOT apply: the stored ban SHALL be remediated as a ban, with the origin of that decision. Otherwise the remap would soften the ban to a captcha and the bypass would then let the request through, which is a ban turned into a pass in two hops. An edge `ban: pass` SHALL still apply. An edge `captcha: pass` SHALL still apply. A stored captcha with no edge is bypassed by the action rule, not by the remap. Both lookup paths (cache lookup and live lookup) SHALL behave the same.

#### Scenario: Remapped ban stays a ban
- **WHEN** `originBasedDecisionRemap` is `{CAPI: {ban: captcha}}` and the stored kind is ban (`t`) origin `CAPI`
- **AND** a matching action row carries `bypassCaptcha`
- **THEN** ServeHTTP remediates as ban

#### Scenario: Same decision without the rule is a captcha
- **WHEN** `originBasedDecisionRemap` is `{CAPI: {ban: captcha}}` and the stored kind is ban (`t`) origin `CAPI`
- **AND** no matching action row carries `bypassCaptcha`
- **THEN** ServeHTTP remediates as captcha (`c`)

#### Scenario: Ban to pass still passes
- **WHEN** `originBasedDecisionRemap` is `{CAPI: {ban: pass}}` and the stored kind is ban (`t`) origin `CAPI`
- **AND** a matching action row carries `bypassCaptcha`
- **THEN** ServeHTTP does not remediate
- **AND** AppSec/next still run
