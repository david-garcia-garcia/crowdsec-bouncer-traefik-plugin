## Purpose

Which decisions a LAPI connection asks CrowdSec for, by origin and by scenario: how `lapiOrigins`, `lapiScenariosContaining` and `lapiScenariosNotContaining` are validated, normalized and sent.

## Requirements

### Requirement: Filters select the decisions LAPI returns
In `stream`, `live` and `none`, every decision request of a connection SHALL carry its configured filters: `lapiOrigins` as `origins`, `lapiScenariosContaining` as `scenarios_containing`, and `lapiScenariosNotContaining` as `scenarios_not_containing`. This covers the stream request, the live IP query and the live header-scope query. Each parameter SHALL appear at most once, with its words separated by commas.

#### Scenario: Stream request carries the filters
- **WHEN** a `stream` connection sets `lapiOrigins` to `cscli` and `crowdsec`
- **THEN** every stream request, with `startup=true` and with `startup=false`, has one `origins` parameter whose value is `crowdsec,cscli`

#### Scenario: Both live queries carry the filters
- **WHEN** a `live` or `none` connection sets `lapiScenariosNotContaining` to `http-probing` and a router maps a header scope
- **THEN** the IP query and the header-scope query both have `scenarios_not_containing=http-probing`

#### Scenario: A filtered-out decision does not block
- **WHEN** `lapiOrigins` is `console`, one address has a ban of origin `console` and another has a ban of origin `cscli`
- **THEN** the first address is banned and the second one is not

### Requirement: Requests without filters stay the same
A filter that is omitted, empty, or has only blank words SHALL NOT be sent. A connection with no filter SHALL send the query parameters of a configuration without these settings. An empty parameter MUST NOT be sent: LAPI answers an empty `origins` with no decision, and an empty `scenarios_not_containing` excludes every decision.

#### Scenario: No filter configured
- **WHEN** none of the three settings is set
- **THEN** the stream request is `startup=<bool>&scopes=ip,range` and the live IP query is `ip=<address>`

#### Scenario: Only blank words
- **WHEN** `lapiScenariosNotContaining` is `[" ", ","]`
- **THEN** no request has a `scenarios_not_containing` parameter

### Requirement: Filter values are normalized
Each entry SHALL be split on commas and each word trimmed; blank words SHALL be dropped. An origin equal to a CrowdSec origin in another case SHALL take the CrowdSec spelling: `cscli`, `crowdsec`, `console`, `cscli-import`, `lists`, `CAPI`, `remediation_sync`. Any other origin SHALL be kept as written. Scenario words SHALL be lowercased, because LAPI matches them in any case. Each list SHALL then be de-duplicated and sorted.

#### Scenario: Known origin in another case
- **WHEN** `lapiOrigins` is `["capi", "CSCLI "]`
- **THEN** the request asks for the origins `CAPI` and `cscli`

#### Scenario: Equivalent lists
- **WHEN** one configuration has `lapiOrigins` `["cscli,CAPI"]` and another has `["capi", "cscli", "", "cscli"]`
- **THEN** both send the same request

#### Scenario: Trailing comma in an exclusion
- **WHEN** `lapiScenariosNotContaining` is `["http,"]`
- **THEN** the request has `scenarios_not_containing=http`

### Requirement: Filter values cannot change the query
Every filter word SHALL be URL-encoded, so a character such as `&`, `#`, `+`, `%`, `=` or a space reaches LAPI as part of the word.

#### Scenario: Reserved characters in a word
- **WHEN** `lapiScenariosContaining` is `["a&startup=true#b+c d"]`
- **THEN** LAPI decodes one `scenarios_containing` parameter with the value `a&startup=true#b+c d`
- **AND** the other parameters are unchanged

### Requirement: Blocklist name in lapiOrigins is a startup error
On a middleware with `lapiEnabled: true`, in every mode, a word of `lapiOrigins` that starts with `lists:` in any case SHALL stop the middleware at startup. The error SHALL name `lapiOrigins` and the word, and SHALL say that LAPI's origin is `lists`, that `lapiScenariosContaining` selects one blocklist by name, and that the `lists:<name>` spelling belongs to `bouncerOriginBasedDecisionRemap`. A middleware with `lapiEnabled: false` SHALL NOT be checked.

#### Scenario: Blocklist name on the owner
- **WHEN** `lapiEnabled` is true and `lapiOrigins` has the entry `cscli,Lists:firehol_level1`
- **THEN** the middleware does not start and the error names `lapiOrigins` and `Lists:firehol_level1`

#### Scenario: Middleware that does not connect
- **WHEN** `lapiEnabled` is false and `lapiOrigins` is `lists:firehol_level1`
- **THEN** this setting does not stop the middleware

### Requirement: Unknown origin logs one warning
When `lapiOrigins` has words that are not a CrowdSec origin, the connection SHALL send them as written and log one WARN naming them when it opens. The WARN SHALL NOT stop startup or be repeated per request, per poll or when the connection is reused after a reload. An origin that starts with `crowdsec/` followed by a non-empty name is one a CrowdSec profile sets, and SHALL NOT be named in the WARN.

#### Scenario: Unknown origins
- **WHEN** a `stream` connection opens with `lapiOrigins` `["cscli", "foo", "bar"]`
- **THEN** one WARN names `bar` and `foo` and not `cscli`
- **AND** the request asks for `bar`, `cscli` and `foo`

#### Scenario: Origin set by a profile
- **WHEN** a connection opens with `lapiOrigins` `["crowdsec/my-Profile"]`
- **THEN** no unknown-origin WARN is logged
- **AND** the request asks for `crowdsec/my-Profile`

#### Scenario: Profile prefix without a name
- **WHEN** a connection opens with `lapiOrigins` `["crowdsec/"]`
- **THEN** the WARN names `crowdsec/`

### Requirement: Stream filters log one warning
When a `stream` connection opens with any filter that has a word, it SHALL log one WARN saying that the filters can hide decisions: LAPI keeps the longest decision per value and type before it applies the filters. The WARN SHALL NOT stop startup or be repeated per poll or when the connection is reused after a reload. It SHALL be logged in addition to the unknown-origin WARN. `live`, `none`, and `alone` SHALL NOT log it, and blank-only filters SHALL NOT log it.

#### Scenario: Filter in stream
- **WHEN** a `stream` connection opens with `lapiOrigins` `["cscli"]`
- **THEN** exactly one WARN says that the stream filters can hide decisions

#### Scenario: Unknown origin in stream
- **WHEN** a `stream` connection opens with `lapiOrigins` `["cscli", "foo"]`
- **THEN** one WARN names `foo` and one WARN says that the stream filters can hide decisions

#### Scenario: Filter in live
- **WHEN** a `live` connection opens with `lapiScenariosNotContaining` `["http"]`
- **THEN** no WARN about the stream filters is logged

### Requirement: Alone mode ignores the filters
In `alone`, the filters SHALL NOT be sent to CAPI. When any filter has a word, the connection SHALL log one WARN when it opens saying that `alone` ignores the filters, and SHALL NOT log the unknown-origin WARN.

#### Scenario: Filter in alone
- **WHEN** an `alone` connection opens with `lapiOrigins` `["foo"]`
- **THEN** the stream request to CAPI has only `startup`
- **AND** exactly one WARN about the filters is logged, and it says that they are ignored
