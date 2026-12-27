## Purpose

Startup validation for plugin configuration in `pkg/configuration.ValidateParams`.

## Requirements

### Requirement: AppSec URL uses effective scheme
`ValidateParams` SHALL validate the AppSec URL using the effective AppSec scheme: `appsecScheme` when non-empty, otherwise `lapiScheme`. It MUST NOT pass `lapiScheme` when AppSec has its own scheme. This URL check SHALL run only when `appsecEnabled` is true.

#### Scenario: Distinct AppSec HTTPS scheme
- **WHEN** `appsecEnabled` is true, `appsecScheme` is `https` and `lapiScheme` is `http`
- **THEN** AppSec URL validation uses `https://` format
- **AND** an invalid AppSec host fails at `ValidateParams`

### Requirement: AppSec HTTPS CA validated at startup
When `appsecEnabled` is true, `appsecScheme` is explicitly set to `https`, and `appsecTlsInsecureVerify` is false, `ValidateParams` SHALL parse `appsecTlsCertificateAuthority` PEM when provided, rejecting invalid PEM the same way LAPI CA is rejected.

#### Scenario: Invalid AppSec CA with LAPI HTTP
- **WHEN** `appsecEnabled` is true, `lapiScheme` is `http`, `appsecScheme` is `https`, and AppSec CA PEM is garbage
- **THEN** `ValidateParams` returns an error

### Requirement: Alone mode validates captcha templates and logging
In `lapiMode: alone`, `ValidateParams` SHALL still validate captcha site/secret keys when `captchaEnabled` is true, and log level / writable log file path. Empty `CaptchaFilePath` or a `GetTemplate` failure MUST NOT fail `ValidateParams`. An unloadable ban template MUST NOT fail `ValidateParams`. It MAY skip LAPI URL, LAPI key, and LAPI TLS checks after CAPI credential validation. Empty site or secret after file-then-field lookup SHALL fail even when `CaptchaGateSecret` is set. When `appsecEnabled` is true, it SHALL still validate AppSec URL, AppSec key, and AppSec HTTPS CA.

#### Scenario: Alone mode missing captcha keys
- **WHEN** mode is `alone`, `captchaEnabled` is true, failure action is `captcha`, provider is set, `CaptchaGateSecret` is set, and site/secret keys are empty
- **THEN** `ValidateParams` returns an error that names `CaptchaSiteKey` cannot be empty

#### Scenario: Alone mode invalid log level
- **WHEN** mode is `alone` and log level is not one of DEBUG/INFO/WARN/ERROR
- **THEN** `ValidateParams` returns an error

#### Scenario: Alone mode empty captcha path
- **WHEN** mode is `alone`, `captchaEnabled` is true, provider is set, site, secret, and gate resolve non-empty, and `CaptchaFilePath` is empty
- **THEN** `ValidateParams` returns no error from the captcha template

### Requirement: Instance open versus subscribe validation
`ValidateParams` SHALL enforce the open-vs-subscribe matrix for each leg (LAPI, AppSec, captcha, ModSec, and the rate limit). When `bouncerEnabled` is false and the leg enable flag is false, a non-empty instance name, API key, or client certificate for that leg SHALL fail validation (E2). Captcha E2 is a leftover `captchaInstanceName` (not leftover owner-read `captcha*` keys). ModSec E2 is a leftover `modsecInstanceName` (not leftover owner-read `modsec*` keys). Rate-limit E2 is a leftover `rateLimitInstanceName` (not leftover owner-read `rateLimit*` keys, which a subscriber ignores). When `bouncerEnabled` is true, the leg enable flag is false, and the instance name is omitted after prepopulation rules, the bouncer SHALL NOT subscribe and validation SHALL succeed without treating the leg as open (E3). When a LAPI or AppSec enable flag is true and neither API key nor client certificate can build that client, `ValidateParams` or subsequent `Open` failure SHALL fail `New` for that middleware. When `captchaEnabled` is true, owner-style captcha checks SHALL fail `New` if provider, keys, or gate secret cannot build the client. When `modsecEnabled` is true, owner-style ModSec checks SHALL fail `New` if `modsecUrl` or `modsecBodyLimit` cannot build the client. When `rateLimitEnabled` is true, the owner-style rate-limit checks of requirement "Rate-limit settings are validated only on the owner" SHALL fail `New`. An empty or unloadable captcha template MUST NOT fail `New`.

#### Scenario: Leftover instance name with nothing enabled fails
- **WHEN** `bouncerEnabled` is false, `lapiEnabled` is false, and `lapiInstanceName` is `shared`
- **THEN** `ValidateParams` returns an error

#### Scenario: Bouncer with LAPI leg off and no name succeeds
- **WHEN** `bouncerEnabled` is true, `lapiEnabled` is false, AppSec is disabled, and `lapiInstanceName` is omitted
- **THEN** `ValidateParams` returns no error

#### Scenario: Leftover captcha instance name with nothing enabled fails
- **WHEN** `bouncerEnabled` is false, `captchaEnabled` is false, and `captchaInstanceName` is `shared`
- **THEN** `ValidateParams` returns an error

#### Scenario: Leftover ModSec instance name with nothing enabled fails
- **WHEN** `bouncerEnabled` is false, `modsecEnabled` is false, and `modsecInstanceName` is `shared`
- **THEN** `ValidateParams` returns an error

#### Scenario: Leftover rate-limit instance name with nothing enabled fails
- **WHEN** `bouncerEnabled` is false, `rateLimitEnabled` is false, and `rateLimitInstanceName` is `shared`
- **THEN** `ValidateParams` returns an error

#### Scenario: Rate-limit subscriber ignores leftover owner-read keys
- **WHEN** `bouncerEnabled` is true, `rateLimitEnabled` is false, `rateLimitInstanceName` is `shared`, and `rateLimitBuckets` has a row with `window: 500ms`
- **THEN** `ValidateParams` returns no error

### Requirement: crowdsecMode appsec value is rejected
`ValidateParams` SHALL reject `lapiMode: appsec` as an invalid mode value (E4). AppSec-only setups SHALL use `lapiEnabled: false` instead.

#### Scenario: Legacy appsec mode fails startup
- **WHEN** `lapiMode` is `appsec`
- **THEN** `ValidateParams` returns an error

### Requirement: ValidateParams test coverage for mode and helper gaps
The configuration package SHALL include unit tests covering: custom captcha provider missing fields; AppSec failure action `captcha` without a captcha instance name; **LAPI disabled AppSec-only path (replaces appsec mode without LAPI key)**; alone mode captcha key failures; empty or unloadable captcha and ban templates that warn and do not fail `New`; `GetTemplate` error paths; `validateURL` bad host; `BouncerRemediationStatusCode` bounds 99/600; `LapiUpdateMaxFailure: -1` acceptance; **instance name E2/E3 cases including captcha**; invalid `BouncerActionRules` that fail `ValidateParams`; empty lists that pass; fully empty predicates and `.*` method-only-as-any that fail; method-only and host-only rules that pass; missing name, `:`, duplicate names, unknown action tokens, duplicate tokens, empty/omitted action, and `ban` mixed with other tokens.

#### Scenario: AppSec captcha without instance name rejected
- **WHEN** `bouncerAppsecFailureAction` is `captcha` and `captchaInstanceName` is empty after owner-fill rules
- **THEN** `ValidateParams` returns an error

### Requirement: Redis password file resolved only when Redis is enabled
`ValidateParams` SHALL resolve `LapiRedisPassword` and `LapiRedisPasswordFile` only when `lapiRedisEnabled` is true. When `lapiRedisEnabled` is false, a missing, directory, or unreadable `lapiRedisPasswordFile` MUST NOT fail startup. When `lapiRedisEnabled` is true, a non-empty `lapiRedisPasswordFile` that is missing, a directory, or unreadable SHALL fail startup. An empty password with an empty file path SHALL still be accepted when Redis is enabled.

#### Scenario: Disabled Redis ignores a missing password file
- **WHEN** `lapiRedisEnabled` is false and `lapiRedisPasswordFile` names a path that does not exist
- **THEN** `ValidateParams` returns no error

#### Scenario: Disabled Redis ignores a stale password file
- **WHEN** `lapiRedisEnabled` is false and `lapiRedisPasswordFile` names a directory or an unreadable path
- **THEN** `ValidateParams` returns no error

#### Scenario: Enabled Redis still rejects a missing password file
- **WHEN** `lapiRedisEnabled` is true and `lapiRedisPasswordFile` names a path that does not exist
- **THEN** `ValidateParams` returns an error

#### Scenario: Enabled Redis accepts an empty password with no file
- **WHEN** `lapiRedisEnabled` is true, `lapiRedisPassword` is empty, and `lapiRedisPasswordFile` is empty
- **THEN** `ValidateParams` returns no error

### Requirement: Enabled AppSec requires a listener host
When `appsecEnabled` is true, `ValidateParams` SHALL reject an empty `appsecHost` and any AppSec URL that `http.NewRequest` accepts only because the host is missing. When `appsecEnabled` is false, `ValidateParams` MUST NOT fail solely because `appsecHost` is empty. Shared LAPI URL validation MUST accept an empty host.

#### Scenario: Enabled AppSec with empty host is rejected
- **WHEN** `appsecEnabled` is true and `appsecHost` is empty
- **THEN** `ValidateParams` returns an error

#### Scenario: Disabled AppSec with empty host is accepted
- **WHEN** `appsecEnabled` is false, `appsecHost` is empty, and the rest of the config is valid
- **THEN** `ValidateParams` returns nil

### Requirement: Reject empty captcha site and secret after lookup
When `captchaEnabled` is true, `ValidateParams` SHALL resolve `CaptchaSiteKey` and `CaptchaSecretKey` with the same file-then-field lookup used for `CaptchaGateSecret`. After a successful lookup it SHALL reject an empty trimmed string for the site key. It SHALL reject an empty trimmed secret when `captchaProvider` is not `recaptcha-enterprise`. When `captchaProvider` is `recaptcha-enterprise`, an empty secret SHALL pass. Site is still checked first. The trigger is `captchaEnabled`, not a leftover provider on a subscriber and not a captcha failure action. Error text SHALL be `CaptchaSiteKey: cannot be empty when CaptchaProvider is set` and `CaptchaSecretKey: cannot be empty when CaptchaProvider is set`. A `ValidateParams` failure from this rule SHALL cause `New` to return a nil handler and that error without opening LAPI.

#### Scenario: Provider set with empty site and secret
- **WHEN** `captchaEnabled` is true, `captchaProvider` is set, `CaptchaGateSecret` is set, and both site and secret resolve empty
- **THEN** `ValidateParams` returns `CaptchaSiteKey: cannot be empty when CaptchaProvider is set`

#### Scenario: Only site empty
- **WHEN** `captchaEnabled` is true, `captchaProvider` is set, secret is non-empty, and site resolves empty
- **THEN** `ValidateParams` returns `CaptchaSiteKey: cannot be empty when CaptchaProvider is set`

#### Scenario: Only secret empty
- **WHEN** `captchaEnabled` is true, `captchaProvider` is `hcaptcha`, `recaptcha`, `turnstile`, `custom`, or `eucaptcha`, site is non-empty, and secret resolves empty
- **THEN** `ValidateParams` returns `CaptchaSecretKey: cannot be empty when CaptchaProvider is set`

#### Scenario: Enterprise empty secret is accepted
- **WHEN** `captchaEnabled` is true, `captchaProvider` is `recaptcha-enterprise`, site is non-empty, gate is set, required enterprise knobs are set, and secret resolves empty
- **THEN** `ValidateParams` returns no error from the secret

#### Scenario: Whitespace-only site is empty
- **WHEN** `captchaEnabled` is true, `captchaProvider` is set, and site is only whitespace
- **THEN** `ValidateParams` returns `CaptchaSiteKey: cannot be empty when CaptchaProvider is set`

#### Scenario: Default ban action still rejects empty keys
- **WHEN** `captchaEnabled` is true, `captchaProvider` is set, failure actions are the default `ban`, and site/secret resolve empty
- **THEN** `ValidateParams` returns an error that names the empty site key

#### Scenario: New returns no handler
- **WHEN** `New` is called with `captchaEnabled` true, `captchaProvider` set, `CaptchaGateSecret` set, and empty site key
- **THEN** `New` returns a nil handler and an error
- **AND** it does not open LAPI

#### Scenario: Subscriber leftover provider does not require keys
- **WHEN** `captchaEnabled` is false and leftover `captchaProvider` is set with empty site and secret
- **THEN** `ValidateParams` does not fail from this rule

### Requirement: AppSec URL key and HTTPS CA validated only when enabled
When `appsecEnabled` is true, `ValidateParams` SHALL validate AppSec URL (effective scheme), AppSec key file-then-field lookup, and AppSec HTTPS CA PEM (explicit `https` scheme and insecure-verify false) in every `lapiMode`. When `appsecEnabled` is false, it MUST NOT validate AppSec host, URL, key, or CA, even if leftover fields are set. Alone mode SHALL still skip LAPI URL, LAPI key, and LAPI TLS after CAPI machine id and password. Live, stream, and none modes SHALL still validate LAPI. An empty AppSec key after a successful lookup SHALL still pass.

#### Scenario: Alone AppSec on with invalid CA
- **WHEN** mode is `alone`, CAPI machine id and password are set, `appsecEnabled` is true, `appsecScheme` is `https`, and AppSec CA PEM is garbage
- **THEN** `ValidateParams` returns an error

#### Scenario: Alone AppSec on with missing key file
- **WHEN** mode is `alone`, CAPI machine id and password are set, `appsecEnabled` is true, and `appsecKeyFile` names a missing path
- **THEN** `ValidateParams` returns an error that names `AppsecKey` and an invalid path

#### Scenario: Alone AppSec off leftover CA and key file
- **WHEN** mode is `alone`, CAPI machine id and password are set, `appsecEnabled` is false, AppSec CA PEM is garbage, and `appsecKeyFile` names a missing path
- **THEN** `ValidateParams` returns no error

#### Scenario: Live AppSec off leftover CA and key file
- **WHEN** mode is `live` or `stream`, LAPI is valid, `appsecEnabled` is false, AppSec CA PEM is garbage, and `appsecKeyFile` names a missing path
- **THEN** `ValidateParams` returns no error

#### Scenario: Live AppSec on with invalid CA
- **WHEN** mode is `live` or `stream`, LAPI is valid, `appsecEnabled` is true, `appsecScheme` is `https`, and AppSec CA PEM is garbage
- **THEN** `ValidateParams` returns an error

#### Scenario: Live AppSec on with missing key file
- **WHEN** mode is `live` or `stream`, LAPI is valid, `appsecEnabled` is true, and `appsecKeyFile` names a missing path
- **THEN** `ValidateParams` returns an error that names `AppsecKey` and an invalid path

### Requirement: Provider set requires a loadable captcha template
When `captchaEnabled` is true, `ValidateParams` MUST NOT fail `New` because `CaptchaFilePath` is empty or `GetTemplate` fails for that path. Site key, secret, and gate secret stay required when a captcha provider is set. The captcha owner SHALL emit one WARN `crowdsec captcha template unavailable` when the captcha file is empty (`reason` `empty`) or not loadable (`reason` `unloadable`), succeed, and leave the client not valid so a captcha remediation uses the ban path. The plugin MUST NOT invent a bundled default captcha template. Bounce-only (`captchaEnabled` false) MUST NOT read unused default `/captcha.html` and MUST NOT emit this WARN.

#### Scenario: Provider set with empty captcha path
- **WHEN** `captchaEnabled` is true, `captchaProvider` is set, site, secret, and gate resolve non-empty, and `CaptchaFilePath` is empty
- **THEN** `ValidateParams` returns no error from the captcha template
- **AND** `New` returns a handler
- **AND** the log contains WARN `crowdsec captcha template unavailable` with `reason` `empty`

#### Scenario: Provider set with unreadable captcha path
- **WHEN** `captchaEnabled` is true, `captchaProvider` is set, and `CaptchaFilePath` names a missing or unparseable file
- **THEN** `ValidateParams` returns no error from the captcha template
- **AND** `New` returns a handler
- **AND** the log contains WARN `crowdsec captcha template unavailable` with `reason` `unloadable`

#### Scenario: Empty ban path still accepted
- **WHEN** `captchaEnabled` is true, `captchaProvider` is set, captcha path is loadable, and `BouncerBanFilePath` is empty
- **THEN** `ValidateParams` returns no error from the ban template

#### Scenario: Client.New succeeds with Valid false
- **WHEN** `Client.New` is called with a non-empty provider and an empty or unreadable captcha template path
- **THEN** `Client.New` returns no error
- **AND** the client is not valid
- **AND** the log contains WARN `crowdsec captcha template unavailable`

#### Scenario: New returns a handler on empty captcha path
- **WHEN** `New` is called with `captchaEnabled` true, `captchaProvider` set, site, secret, and gate set, and empty `CaptchaFilePath`
- **THEN** `New` returns a handler
- **AND** a captcha remediation uses the ban path

#### Scenario: Bounce-only unused default is not warned
- **WHEN** `captchaEnabled` is false, `bouncerEnabled` is true, and leftover `CaptchaFilePath` is `/captcha.html`
- **THEN** `ValidateParams` returns no error from the captcha template
- **AND** the log MUST NOT contain WARN `crowdsec captcha template unavailable`

### Requirement: Ban template empty or unloadable warns at Bouncer New
When `BouncerBanFilePath` is empty or `GetTemplate` fails for that path, `ValidateParams` MUST NOT fail `New`. `bouncer.New` SHALL emit one WARN `crowdsec bouncer ban template unavailable` (`reason` `empty` or `unloadable`), keep the ban template unset, and succeed. Ban remediation SHALL write the remediation status with an empty body. The plugin MUST NOT invent a bundled default ban page. This WARN SHALL NOT repeat on every request.

#### Scenario: Empty ban path warns and stays bodyless
- **WHEN** `BouncerBanFilePath` is empty
- **THEN** `ValidateParams` returns no error from the ban template
- **AND** `bouncer.New` succeeds
- **AND** the log contains WARN `crowdsec bouncer ban template unavailable` with `reason` `empty`
- **AND** a GET ban writes the remediation status with an empty body

#### Scenario: Unloadable ban path warns and stays bodyless
- **WHEN** `BouncerBanFilePath` names a missing or unparseable file
- **THEN** `ValidateParams` returns no error from the ban template
- **AND** `bouncer.New` succeeds
- **AND** the log contains WARN `crowdsec bouncer ban template unavailable` with `reason` `unloadable`
- **AND** a GET ban writes the remediation status with an empty body

### Requirement: CaptchaCustomValidateBody accepted tokens
`ValidateParams` SHALL trim `CaptchaCustomValidateBody` and accept only `""`, `form`, and `json` (exact lowercase). Any other token SHALL fail for any provider. `json` SHALL fail when `captchaProvider` is not `custom`. Empty or `form` on a built-in provider SHALL pass and be ignored. Error text SHALL name `CaptchaCustomValidateBody`. Unknown-token errors SHALL be `CaptchaCustomValidateBody: must be empty, form, or json`. Built-in-plus-`json` errors SHALL be `CaptchaCustomValidateBody: json is only valid when CaptchaProvider is custom`.

#### Scenario: Custom json accepted
- **WHEN** the provider is `custom`, the four required custom strings are set, and `CaptchaCustomValidateBody` is `json`
- **THEN** `ValidateParams` returns no error

#### Scenario: Custom form or omit accepted
- **WHEN** the provider is `custom`, the four required custom strings are set, and `CaptchaCustomValidateBody` is empty or `form`
- **THEN** `ValidateParams` returns no error

#### Scenario: Built-in json rejected
- **WHEN** the provider is hcaptcha, recaptcha, or turnstile and `CaptchaCustomValidateBody` is `json`
- **THEN** `ValidateParams` returns `CaptchaCustomValidateBody: json is only valid when CaptchaProvider is custom`

#### Scenario: Unknown token rejected
- **WHEN** `CaptchaCustomValidateBody` is `JSON`, `Form`, or any other token that is not empty, `form`, or `json` after trim
- **THEN** `ValidateParams` returns `CaptchaCustomValidateBody: must be empty, form, or json`

#### Scenario: Built-in form or omit accepted
- **WHEN** the provider is a built-in and `CaptchaCustomValidateBody` is empty or `form`
- **THEN** `ValidateParams` returns no error

#### Scenario: Whitespace-padded json is json
- **WHEN** the provider is `custom`, the four required custom strings are set, and `CaptchaCustomValidateBody` is ` json `
- **THEN** `ValidateParams` returns no error

### Requirement: Public Config keys use domain prefixes
`Config` SHALL expose flat public JSON keys whose first syllable is the piece that reads them (`lapi`, `appsec`, `bouncer`, `captcha`, `modsec`). Own-axis captcha keys SHALL be `captchaEnabled` and `captchaInstanceName`. Owner-read captcha settings SHALL be `captcha*` (`Captcha*` Go fields). Own-axis ModSec keys SHALL be `modsecEnabled` and `modsecInstanceName`. Owner-read ModSec settings SHALL be `modsec*` (`Modsec*` Go fields). Per-router ModSec failure action SHALL be `bouncerModsecFailureAction`. The plugin MUST NOT accept old `bouncerCaptcha*` keys as aliases. Logging keys (`logLevel`, `logFormat`) and `reclaimGraceSeconds` SHALL stay unprefixed. The plugin MUST NOT accept old `crowdsec*` keys, source-plugin `modSecurityUrl` camelCase, or unprefixed router knobs as aliases, and MUST NOT nest those maps. `GetVariable` lookup strings SHALL be the Go field names (`LapiKey`, `LapiTLSClientCertificate`, `AppsecKey`, `CaptchaSiteKey`). TLS prefix helpers SHALL be `Lapi` / `Appsec` plus `TLSCertificateAuthority`, `TLSClientCertificate`, and `TLSClientKey`. Validation errors SHALL name the Go field.

#### Scenario: Old crowdsec key is ignored
- **WHEN** operator YAML sets only `crowdsecLapiHost` and omits `lapiHost`
- **THEN** Traefik decode leaves `LapiHost` at the CreateConfig default
- **AND** the old key is not a field on `Config`

#### Scenario: GetVariable uses the new field name
- **WHEN** `GetVariable` is called with `LapiKey` and `LapiKeyFile` names a readable file
- **THEN** the lookup returns that file's trimmed contents
- **AND** a call with `CrowdsecLapiKey` does not resolve `LapiKeyFile`

#### Scenario: Captcha own-axis keys are captcha-prefixed
- **WHEN** the operator sets `captchaEnabled` and `captchaInstanceName`
- **THEN** those keys decode onto `CaptchaEnabled` and `CaptchaInstanceName`
- **AND** owner-read settings are `captcha*`

#### Scenario: Old bouncerCaptcha key is ignored
- **WHEN** operator YAML sets only `bouncerCaptchaSiteKey` and omits `captchaSiteKey`
- **THEN** Traefik decode leaves `CaptchaSiteKey` at the CreateConfig default
- **AND** the old key is not a field on `Config`

#### Scenario: ModSec own-axis keys are modsec-prefixed
- **WHEN** the operator sets `modsecEnabled` and `modsecInstanceName`
- **THEN** those keys decode onto `ModsecEnabled` and `ModsecInstanceName`
- **AND** owner-read settings are `modsec*`

#### Scenario: Source camelCase URL is ignored
- **WHEN** operator YAML sets only `modSecurityUrl` and omits `modsecUrl`
- **THEN** Traefik decode leaves `ModsecUrl` empty
- **AND** the source key is not a field on `Config`

### Requirement: Captcha own-axis keys and default
`Config` SHALL expose `captchaEnabled` (Go `CaptchaEnabled`, default false) and `captchaInstanceName` (Go `CaptchaInstanceName`, default empty). `CreateConfig` MUST NOT default `captchaEnabled` true from a set `captchaProvider`. Owner-style captcha checks (provider, site/secret keys, gate secret, loadable template, custom-validate body tokens) SHALL run only when `captchaEnabled` is true. A subscriber leftover owner-read `captcha*` MUST NOT fail those checks. Empty secret SHALL fail those checks only when the provider is not `recaptcha-enterprise`.

#### Scenario: Default is false
- **WHEN** the operator omits `captchaEnabled`
- **THEN** `CreateConfig` leaves it false
- **AND** a set `captchaProvider` does not own captcha

#### Scenario: Subscriber leftover keys do not fail ValidateParams
- **WHEN** `captchaEnabled` is false, `bouncerEnabled` is true, `captchaInstanceName` is `shared`, and leftover `captchaProvider` is set with empty keys
- **THEN** `ValidateParams` returns no error from owner-style captcha checks

#### Scenario: Owner missing keys fail
- **WHEN** `captchaEnabled` is true and site resolves empty
- **THEN** `ValidateParams` returns an error that names the empty key

#### Scenario: Owner missing secret fails except enterprise
- **WHEN** `captchaEnabled` is true, the provider is `hcaptcha`, `recaptcha`, `turnstile`, `custom`, or `eucaptcha`, and secret resolves empty
- **THEN** `ValidateParams` returns an error that names the empty secret

### Requirement: Invalid action rules fail ValidateParams
`ValidateParams` SHALL compile `BouncerActionRules` with the shared action-list constructor (predicate compile plus name/action token rules). An omitted or empty list SHALL pass (that setting is off). A row SHALL fail when path, host, headers, and cookies are all absent (omitted or empty after trim / empty map) AND method is any (omitted, empty after trim, or a match-everything pattern such as `.*`). A method-only or host-only row SHALL pass when `name` and `action` are valid. `!!` SHALL fail. A leading `!` with an empty pattern SHALL fail. A method, path, host, header, or cookie pattern that Go `regexp.Compile` rejects SHALL fail.

`name` empty after trim SHALL fail with inner stem `name: empty`. `name` containing `:` SHALL fail with inner stem `name: contains colon`. A duplicate `name` SHALL fail with inner stem `name: duplicate`. Omitted or empty `action` SHALL fail with inner stem `action: empty`. An unknown token SHALL fail with inner stem `action: unknown %q`. A duplicate token SHALL fail with inner stem `action: duplicate`. `ban` with any other token SHALL fail with inner stem `action: ban must be alone`. `captcha` with `bypassCaptcha` SHALL fail with inner stem `action: captcha with bypassCaptcha`. `bypassCaptcha` alone, or with any of `bypass`, `bypassLapi`, `bypassAppsec`, SHALL pass. Inner errors SHALL be index-prefixed `rule %d: …`. `ValidateParams` SHALL wrap `BouncerActionRules: %w`. Captcha with no usable captcha client MUST NOT fail `ValidateParams`.

A `ValidateParams` failure from this rule SHALL cause `plugin.New` to return a nil handler and that error without opening LAPI. `bouncer.New` SHALL compile again to store the compiled list; ValidateParams discards the compiled value. The plugin MUST NOT ignore an invalid pattern. `bouncer.New` MUST NOT invent a second wrap. Leftover `bouncerAppsecBypassRules`, `bouncerLapiBypassRules`, and `bouncerDecisionHeader` MUST NOT be fields on `Config`.

#### Scenario: Empty list passes
- **WHEN** `bouncerActionRules` is omitted or empty
- **THEN** `ValidateParams` returns no error from that field

#### Scenario: Fully empty predicates fail New
- **WHEN** `bouncerActionRules` contains `{name: x, action: [bypass]}` with no predicates
- **THEN** `ValidateParams` returns an error that names `BouncerActionRules`
- **AND** `New` returns a nil handler and that error
- **AND** it does not open LAPI

#### Scenario: Match-everything method with no other predicate fails
- **WHEN** `bouncerActionRules` contains `{name: x, method: ".*", action: [bypass]}`
- **THEN** `ValidateParams` returns an error that names `BouncerActionRules`
- **AND** `New` returns a nil handler and that error

#### Scenario: Method-only rule passes
- **WHEN** `bouncerActionRules` contains `{name: options, method: "^OPTIONS$", action: [bypass]}`
- **THEN** `ValidateParams` returns no error from that field

#### Scenario: Host-only rule passes
- **WHEN** `bouncerActionRules` contains `{name: probe, host: "^probe\\.example$", action: [bypass]}`
- **THEN** `ValidateParams` returns no error from that field

#### Scenario: Invalid path regexp fails New
- **WHEN** `bouncerActionRules` contains `{name: x, path: "(", action: [bypass]}`
- **THEN** `ValidateParams` returns an error that names `BouncerActionRules`
- **AND** `New` returns a nil handler and that error
- **AND** it does not open LAPI

#### Scenario: Empty name fails
- **WHEN** `bouncerActionRules` contains `{path: "^/x$", action: [bypass]}`
- **THEN** `ValidateParams` returns an error that names `BouncerActionRules`
- **AND** the error contains `name: empty`

#### Scenario: Name with colon fails
- **WHEN** `bouncerActionRules` contains `{name: "a:b", path: "^/x$", action: [bypass]}`
- **THEN** `ValidateParams` returns an error that names `BouncerActionRules`
- **AND** the error contains `name: contains colon`

#### Scenario: Duplicate names fail
- **WHEN** `bouncerActionRules` contains two rows with `name: healthz`
- **THEN** `ValidateParams` returns an error that names `BouncerActionRules`
- **AND** the error contains `name: duplicate`

#### Scenario: Empty action fails
- **WHEN** `bouncerActionRules` contains `{name: x, path: "^/x$"}`
- **THEN** `ValidateParams` returns an error that names `BouncerActionRules`
- **AND** the error contains `action: empty`

#### Scenario: Unknown action token fails
- **WHEN** `bouncerActionRules` contains `{name: x, path: "^/x$", action: [pass]}`
- **THEN** `ValidateParams` returns an error that names `BouncerActionRules`
- **AND** the error contains `action: unknown`

#### Scenario: Duplicate action token fails
- **WHEN** `bouncerActionRules` contains `{name: x, path: "^/x$", action: [bypass, bypass]}`
- **THEN** `ValidateParams` returns an error that names `BouncerActionRules`
- **AND** the error contains `action: duplicate`

#### Scenario: Ban mixed with skip fails
- **WHEN** `bouncerActionRules` contains `{name: x, path: "^/x$", action: [ban, bypass]}`
- **THEN** `ValidateParams` returns an error that names `BouncerActionRules`
- **AND** the error contains `action: ban must be alone`

#### Scenario: Ban mixed with captcha fails
- **WHEN** `bouncerActionRules` contains `{name: x, path: "^/x$", action: [ban, captcha]}`
- **THEN** `ValidateParams` returns an error that names `BouncerActionRules`
- **AND** the error contains `action: ban must be alone`

#### Scenario: Captcha mixed with bypassCaptcha fails
- **WHEN** `bouncerActionRules` contains `{name: x, path: "^/x$", action: [captcha, bypassCaptcha]}`
- **THEN** `ValidateParams` returns an error that names `BouncerActionRules`
- **AND** the error contains `action: captcha with bypassCaptcha`

#### Scenario: bypassCaptcha with a leg skip passes
- **WHEN** `bouncerActionRules` contains `{name: api, path: "^/api/", action: [bypassCaptcha, bypassAppsec]}`
- **THEN** `ValidateParams` returns no error for that list

#### Scenario: Captcha without captcha client still passes ValidateParams
- **WHEN** `bouncerActionRules` contains `{name: c, path: "^/x$", action: [captcha]}`
- **AND** `captchaEnabled` is false
- **THEN** `ValidateParams` returns no error from that field

#### Scenario: Valid rules pass
- **WHEN** `bouncerActionRules` contains `{name: healthz, path: "^/healthz$", action: [bypass]}` and `{name: decision-ban, headers: {X-Crowdsec-Decision: "^b$"}, action: [ban]}`
- **THEN** `ValidateParams` returns no error from that field

### Requirement: Enabled ModSec requires an absolute URL and a positive body limit
When `modsecEnabled` is true, `ValidateParams` SHALL reject an empty `modsecUrl` and any value that is not an absolute `http` or `https` URL, and SHALL reject `modsecBodyLimit` below 1 (`ModsecBodyLimit: cannot be less than 1`): the body is held in memory, so there is no unlimited value. Omitted `modsecBodyLimit` SHALL be 8388608. When `modsecEnabled` is false, `ValidateParams` MUST NOT fail solely because `modsecUrl` is empty or `modsecBodyLimit` is below 1.

#### Scenario: Enabled ModSec with empty URL is rejected
- **WHEN** `modsecEnabled` is true and `modsecUrl` is empty
- **THEN** `ValidateParams` returns an error

#### Scenario: Disabled ModSec with empty URL is accepted
- **WHEN** `modsecEnabled` is false, `modsecUrl` is empty, and the rest of the config is valid
- **THEN** `ValidateParams` returns nil

#### Scenario: Zero body limit on the ModSec owner is rejected
- **WHEN** `modsecEnabled` is true, `modsecUrl` is valid, and `modsecBodyLimit` is 0
- **THEN** `ValidateParams` returns an error naming `ModsecBodyLimit`

#### Scenario: Zero body limit without ModSec is ignored
- **WHEN** `modsecEnabled` is false and `modsecBodyLimit` is 0
- **THEN** `ValidateParams` returns nil

### Requirement: bouncerModsecFailureAction is passthrough, ban, or captcha
Public config `bouncerModsecFailureAction` SHALL be validated by the same rule as `bouncerLapiFailureAction` and `bouncerAppsecFailureAction`: empty, `passthrough`, `ban`, or `captcha`; `captcha` SHALL need a captcha instance name after owner-fill. Other values, including the old FailMode values `open` and `close`, SHALL fail `ValidateParams`. Empty or omitted SHALL be `passthrough` at runtime (`configuration.EffectiveModsecFailureAction`). This key SHALL be per-router (not on ModSec Client identity). `bouncerModsecFailMode` SHALL NOT be a Config field.

#### Scenario: Default is passthrough
- **WHEN** the operator omits `bouncerModsecFailureAction`
- **THEN** the ModSec failure action is `passthrough`

#### Scenario: Old failMode value fails New
- **WHEN** `bouncerModsecFailureAction` is `open`
- **THEN** `ValidateParams` returns an error naming `BouncerModsecFailureAction`

#### Scenario: Captcha without a captcha instance fails
- **WHEN** `bouncerModsecFailureAction` is `captcha` and the router has no captcha instance name after owner-fill
- **THEN** `ValidateParams` returns an error naming `BouncerModsecFailureAction`

### Requirement: bouncerLapiRedisFailureAction is passthrough, ban, or captcha
Public config `bouncerLapiRedisFailureAction` SHALL be validated by the same rule as `bouncerLapiFailureAction`: empty, `passthrough`, `ban`, or `captcha`; `captcha` SHALL need a captcha instance name after owner-fill. Empty or omitted SHALL be `ban` at runtime (`configuration.EffectiveLapiRedisFailureAction`). This key SHALL be per-router (not on LAPI Client identity). It SHALL apply to every failed LAPI Redis cache read (unreachable, timeout, NOAUTH, TLS, protocol error). `passthrough` SHALL skip the LAPI leg without falling through to LiveLookup.

#### Scenario: Default is ban
- **WHEN** the operator omits `bouncerLapiRedisFailureAction`
- **THEN** a failed LAPI Redis read bans with verdict header `a=ban,r=cache-fail`

#### Scenario: An error reply follows the action
- **WHEN** `bouncerLapiRedisFailureAction` is `passthrough` and Redis answers a read with `-NOAUTH`
- **THEN** the request skips the LAPI leg and continues

#### Scenario: Captcha without a captcha instance fails
- **WHEN** `bouncerLapiRedisFailureAction` is `captcha` and the router has no captcha instance name after owner-fill
- **THEN** `ValidateParams` returns an error naming `BouncerLapiRedisFailureAction`

### Requirement: Rate-limit settings are validated only on the owner
`rateLimitEnabled` SHALL default to false. Only a router with `rateLimitEnabled` true (the owner) SHALL have its `rateLimit*` settings validated, failing with an error that names the setting when a value is invalid; on any other router a leftover invalid bucket, duration, status, or password file SHALL NOT fail startup. `rateLimitFailureAction: captcha` SHALL pass whether or not the owner has a captcha instance name.

When `rateLimitEnabled` is true, `ValidateParams` SHALL fail, with an error that names the setting, when:

- `rateLimitStore` is not `redis` (default `redis`).
- `rateLimitRedisHost` is empty after trim (default `redis:6379`).
- `rateLimitRedisMaxConnections` is below 1 (default 64).
- `rateLimitRedisPasswordFile` is set and cannot be read (file-then-field lookup, as for `lapiRedisPasswordFile`). An empty password with no file SHALL pass.
- `rateLimitAlgorithm` is not `slidingWindow` or `tokenBucket` (default `slidingWindow`).
- `rateLimitSyncRate` is not a Go duration or is negative (default `200ms`; `0` is valid; validated under both algorithms, read only by `slidingWindow`).
- `rateLimitFailureAction` is not `passthrough`, `ban`, or `captcha` (default `passthrough`), with the same stems as `bouncerLapiFailureAction`.
- `rateLimitBackOffAction` is not `passthrough`, `ban`, or `captcha` (default `passthrough`), with the same stems; `captcha` passes as for `rateLimitFailureAction`.
- `rateLimitUnhealthyBackOffPeriodSecs` is below 0 (default `10`; `0` turns the gate off).
- `rateLimitStatusCode` is below 100 or 600 and above (default 429).
- `rateLimitBuckets` is empty.
- a bucket row fails. Inner errors SHALL be index-prefixed `bucket %d: …` and wrapped `RateLimitBuckets: %w`. A row SHALL fail when: `name` is empty after trim, contains `:`, or repeats another row's name; a `method`, `path`, `host`, `headers`, or `cookies` pattern is not valid Go RE2, or `method` is `!!` or a bare `!`; `requests` is below 1; `window` is not a Go duration, is below 1s, or is not a whole number of seconds; `action` is set and is not `ratelimit`, `captcha`, or `log`; `algorithm` is set to any value (the error names `rateLimitAlgorithm`); `burst` is below 0, or is set while `rateLimitAlgorithm` is `slidingWindow` (the error names `rateLimitAlgorithm`); with `tokenBucket`, the full refill `burst` × `window` / `requests` (`burst` defaulting to `requests`) exceeds 8760h; a key part has an unknown `from`; `name` is missing on a `header`, `cookie`, or `query` part or set on any other part; `ipv4Prefix` is outside 1–32 or `ipv6Prefix` outside 1–128, or either is set on a part that is not `from: ip`; `pattern` is not valid Go RE2 or has no capture group.

A row with no predicate SHALL pass (it matches every request). `ValidateParams` SHALL compile and discard the bucket list; the owner's `New` SHALL compile it again into the rate-limit client. A `ValidateParams` failure SHALL cause `plugin.New` to return a nil handler and that error without opening any leg.

#### Scenario: Disabled leg ignores leftover invalid settings
- **WHEN** `rateLimitEnabled` is false
- **AND** `rateLimitBuckets` has a row with `window: 500ms` and `rateLimitRedisPasswordFile` points at a missing file
- **THEN** `ValidateParams` returns no error from those settings

#### Scenario: Enabled leg with no bucket fails
- **WHEN** `rateLimitEnabled` is true and `rateLimitBuckets` is empty
- **THEN** `ValidateParams` fails with an error that names `RateLimitBuckets`

#### Scenario: Fractional window fails
- **WHEN** a bucket has `window: 1500ms`
- **THEN** `ValidateParams` fails with an error that names `RateLimitBuckets` and `bucket 0`

#### Scenario: Catch-all bucket passes
- **WHEN** a bucket has `name`, `requests: 300`, `window: 1m`, a `key` of `from: ip`, and no predicate
- **THEN** `ValidateParams` returns no error from that bucket

#### Scenario: Pattern without a capture group fails
- **WHEN** a key part is `{from: path, pattern: "^/t/[^/]+/"}`
- **THEN** `ValidateParams` fails with an error that names `RateLimitBuckets`

#### Scenario: Captcha failure action on an owner without a captcha passes
- **WHEN** `rateLimitEnabled` is true, `rateLimitFailureAction` is `captcha`, and the owner has no captcha instance name
- **THEN** `ValidateParams` returns no error from that setting

#### Scenario: Captcha bucket on an owner without a captcha passes
- **WHEN** `rateLimitEnabled` is true, a bucket sets `action: captcha`, and the owner has no captcha instance name
- **THEN** `ValidateParams` returns no error from that bucket

#### Scenario: Bucket algorithm fails and names the limiter setting
- **WHEN** a bucket sets `algorithm: slidingWindow`
- **THEN** `ValidateParams` fails with an error that names `RateLimitBuckets`, `bucket 0`, and `rateLimitAlgorithm`

#### Scenario: Token bucket with burst passes
- **WHEN** `rateLimitAlgorithm` is `tokenBucket` and a bucket sets `burst: 20`
- **THEN** `ValidateParams` returns no error from that bucket

#### Scenario: Deny action fails
- **WHEN** a bucket sets `action: deny`
- **THEN** `ValidateParams` fails with an error that names `RateLimitBuckets` and `bucket 0`

#### Scenario: Missing password file fails when enabled
- **WHEN** `rateLimitEnabled` is true and `rateLimitRedisPasswordFile` points at a missing file
- **THEN** `ValidateParams` fails
- **AND** `New` returns a nil handler and that error

### Requirement: appsecBodyLimit is not range-checked
`ValidateParams` MUST NOT reject any `appsecBodyLimit` value. A value of 0 or less SHALL mean the 10485760-byte default (`core_plugin_appsec_client`). `modsecBodyLimit` keeps its own check (`ModsecBodyLimit: cannot be less than 1`).

#### Scenario: Negative AppSec body limit is accepted
- **WHEN** `appsecBodyLimit` is -1 and the rest of the config is valid
- **THEN** `ValidateParams` returns nil

#### Scenario: Zero ModSec body limit is still rejected
- **WHEN** `modsecEnabled` is true, `modsecUrl` is valid, and `modsecBodyLimit` is 0
- **THEN** `ValidateParams` returns an error naming `ModsecBodyLimit`

### Requirement: Backoff periods are the only gate knobs
`lapiUnhealthyBackOffPeriodSecs`, `appsecUnhealthyBackOffPeriodSecs`, and `modsecUnhealthyBackOffPeriodSecs` SHALL each default to 10. `0` SHALL disable that leg's gate. All three SHALL be in the `requiredInt0` check: a negative period SHALL fail `ValidateParams` with `<Field>: cannot be less than 0`. No leg SHALL have a ratio, threshold, or max-period knob. In `stream` and `alone` the LAPI period SHALL be accepted and ignored.

#### Scenario: Default periods are 10
- **WHEN** the operator omits all three backoff periods
- **THEN** each period is 10 seconds

#### Scenario: Zero disables the AppSec gate
- **WHEN** `appsecUnhealthyBackOffPeriodSecs` is 0
- **THEN** the AppSec Client holds no gate

#### Scenario: Negative ModSec backoff fails
- **WHEN** `modsecUnhealthyBackOffPeriodSecs` is -1
- **THEN** `ValidateParams` returns an error naming `ModsecUnhealthyBackOffPeriodSecs`

#### Scenario: Negative LAPI backoff fails
- **WHEN** `lapiUnhealthyBackOffPeriodSecs` is -1
- **THEN** `ValidateParams` returns an error naming `LapiUnhealthyBackOffPeriodSecs`

#### Scenario: Stream accepts the LAPI period
- **WHEN** `lapiMode` is `stream` and `lapiUnhealthyBackOffPeriodSecs` is 30
- **THEN** `ValidateParams` returns nil

### Requirement: Backoff actions are validated like failure actions
`bouncerLapiBackOffAction`, `bouncerAppsecBackOffAction`, and `bouncerModsecBackOffAction` SHALL accept empty, `passthrough`, `ban`, or `captcha`. `captcha` SHALL need a captcha instance name after owner-fill. Any other value SHALL fail `ValidateParams` with an error naming the Go field. Each key SHALL be per-router and MUST NOT enter any Client ownership key.

#### Scenario: Unknown backoff action fails
- **WHEN** `bouncerAppsecBackOffAction` is `open`
- **THEN** `ValidateParams` returns an error naming `BouncerAppsecBackOffAction`

#### Scenario: Captcha backoff without a captcha instance fails
- **WHEN** `bouncerLapiBackOffAction` is `captcha` and the router has no captcha instance name after owner-fill
- **THEN** `ValidateParams` returns an error naming `BouncerLapiBackOffAction`

#### Scenario: Captcha backoff with an owned captcha passes
- **WHEN** `captchaEnabled` is true, `captchaInstanceName` is omitted, and `bouncerModsecBackOffAction` is `captcha`
- **THEN** `ValidateParams` accepts the action

### Requirement: Failure and backoff actions resolve per leg
An empty or omitted action SHALL resolve per leg, never through one shared default. Failure action: LAPI `ban`, AppSec `passthrough`, ModSec `passthrough`, rate limit `passthrough`. Backoff action: LAPI `ban`, AppSec `passthrough`, ModSec `passthrough`. `New()` defaults SHALL be the same values.

#### Scenario: Shipped defaults
- **WHEN** the operator sets none of the failure or backoff action keys
- **THEN** LAPI failure and backoff actions are `ban`
- **AND** AppSec and ModSec failure and backoff actions are `passthrough`

#### Scenario: Empty AppSec failure action is passthrough
- **WHEN** `bouncerAppsecFailureAction` is an empty string
- **THEN** the effective AppSec failure action is `passthrough`

#### Scenario: Empty LAPI failure action is ban
- **WHEN** `bouncerLapiFailureAction` is an empty string
- **THEN** the effective LAPI failure action is `ban`

### Requirement: Request-header settings stay outside the AppSec namespace on a router with AppSec
When `bouncerEnabled` is true and either `appsecEnabled` is true or `appsecInstanceName` is set, `ValidateParams` SHALL fail when `bouncerTraceHeadersCustomName`, `bouncerForwardedHeadersCustomName`, a `bouncerDecisionScopeHeaders` header, or a `bouncerActionRules` `headers` key starts with `X-Crowdsec-Appsec-`, compared case-insensitively. The error SHALL name that setting. `plugin.New` SHALL then return a nil handler and that error before opening any leg. Otherwise those names SHALL pass.

#### Scenario: Trace header in the namespace fails on an AppSec router
- **WHEN** `bouncerEnabled` and `appsecEnabled` are true and `bouncerTraceHeadersCustomName` is `X-Crowdsec-Appsec-Request-Id`
- **THEN** `ValidateParams` returns an error that names `BouncerTraceHeadersCustomName`
- **AND** `New` returns a nil handler and that error

#### Scenario: Casing does not hide the namespace
- **WHEN** `bouncerEnabled` is true, `appsecInstanceName` is set, and `bouncerTraceHeadersCustomName` is `x-crowdsec-appsec-request-id`
- **THEN** `ValidateParams` returns an error that names `BouncerTraceHeadersCustomName`

#### Scenario: Other header settings in the namespace fail
- **WHEN** `bouncerEnabled` and `appsecEnabled` are true
- **AND** `bouncerForwardedHeadersCustomName` is `X-Crowdsec-Appsec-Ip`, or a `bouncerDecisionScopeHeaders` header is `X-Crowdsec-Appsec-Country`, or a `bouncerActionRules` row has a `headers` key `X-Crowdsec-Appsec-Foo`
- **THEN** `ValidateParams` returns an error that names `BouncerForwardedHeadersCustomName`, `BouncerDecisionScopeHeaders`, or `BouncerActionRules` respectively

#### Scenario: Router without AppSec accepts the name
- **WHEN** `appsecEnabled` is false, `appsecInstanceName` is empty, and `bouncerTraceHeadersCustomName` is `X-Crowdsec-Appsec-Request-Id`
- **THEN** `ValidateParams` returns no error from that setting

#### Scenario: A name outside the namespace passes
- **WHEN** `bouncerEnabled` and `appsecEnabled` are true and `bouncerTraceHeadersCustomName` is `X-Request-Id`
- **THEN** `ValidateParams` returns no error from that setting

### Requirement: HTTP timeouts are per-leg Go durations
`Config` SHALL expose, as strings holding Go durations (`time.ParseDuration`), `AppsecHTTPTimeout` (`appsecHttpTimeout`), `ModsecHTTPTimeout` (`modsecHttpTimeout`), `LapiHTTPTimeout` (`lapiHttpTimeout`), `LapiStreamTimeout` (`lapiStreamTimeout`), and `CaptchaSiteverifyHTTPTimeout` (`captchaSiteverifyHttpTimeout`). `CreateConfig` and `configuration.New` SHALL default them to `2s`, `10s`, `2s`, `60s`, and `10s`. `ValidateParams` SHALL parse each one after trimming spaces and SHALL reject a value that does not parse (a bare number without a unit included) or that is 0 or negative; the error SHALL start with the Go field name (for example `LapiHTTPTimeout: `). The legs SHALL read the parsed values through the same parser. `Config` MUST NOT expose a timeout shared by several legs. Setting one timeout MUST NOT move the others. An omitted AppSec scheme or key MAY still copy from LAPI when AppSec is owned; the AppSec timeout MUST NOT copy.

#### Scenario: Defaults
- **WHEN** the operator omits all five timeout keys
- **THEN** `CreateConfig` leaves them at `2s` (AppSec), `10s` (ModSec), `2s` (LAPI), `60s` (LAPI stream), and `10s` (captcha)
- **AND** `ValidateParams` returns no error

#### Scenario: Sub-second values are accepted
- **WHEN** `appsecHttpTimeout` is `500ms` and `lapiHttpTimeout` is `1.5s`
- **THEN** `ValidateParams` returns no error
- **AND** the AppSec timeout is 500 milliseconds and the LAPI timeout is 1.5 seconds

#### Scenario: Zero, negative and unparsable values are invalid
- **WHEN** `lapiHttpTimeout` is `0s`, `-1s`, `2` or `soon`
- **THEN** `ValidateParams` returns an error that starts with `LapiHTTPTimeout: `

#### Scenario: Each key is validated
- **WHEN** only `lapiStreamTimeout` is `0`
- **THEN** `ValidateParams` returns an error that starts with `LapiStreamTimeout: `

#### Scenario: One knob does not move the others
- **WHEN** `lapiHttpTimeout` is `5s` and `appsecHttpTimeout` and `lapiStreamTimeout` are omitted
- **THEN** the LAPI timeout is 5 seconds, the AppSec timeout stays 2 seconds and the LAPI stream timeout stays 60 seconds

### Requirement: WAF body read timeouts are per leg and positive durations
`Config` SHALL expose `AppsecBodyReadTimeout` (`appsecBodyReadTimeout`) and `ModsecBodyReadTimeout` (`modsecBodyReadTimeout`) as Go duration strings. `CreateConfig` and `configuration.New` SHALL default each to `30s`. `ValidateParams` SHALL reject either one when it does not parse or is 0 or negative, with an error that starts with the Go field name; there is no value that disables the deadline. There SHALL be no shared, unprefixed body read timeout key. Setting one MUST NOT move the other.

#### Scenario: Body read defaults are thirty seconds
- **WHEN** the operator omits both keys
- **THEN** `CreateConfig` leaves each knob at `30s`
- **AND** `ValidateParams` returns no error

#### Scenario: Zero body read timeout is invalid
- **WHEN** `modsecBodyReadTimeout` is `0s`
- **THEN** `ValidateParams` returns an error that starts with `ModsecBodyReadTimeout: `

#### Scenario: One body read knob does not move the other
- **WHEN** `appsecBodyReadTimeout` is `5s` and `modsecBodyReadTimeout` is omitted
- **THEN** the AppSec body read timeout is 5 seconds and the ModSec one stays 30 seconds

### Requirement: Connection limits are one positive number per leg
`CreateConfig` SHALL default `appsecMaxConnections`, `lapiMaxConnections`, and `modsecMaxConnections` to 128 and `rateLimitRedisMaxConnections` to 64. `ValidateParams` SHALL fail, with an error that starts with the Go field name, when `appsecMaxConnections` or `lapiMaxConnections` is below 1, and, on the middleware that owns the leg, when `modsecMaxConnections` or `rateLimitRedisMaxConnections` is below 1. There SHALL be no value for "no limit" and no separate setting for the connections kept idle.

#### Scenario: Zero connections fail startup
- **WHEN** `appsecMaxConnections` is 0
- **THEN** `ValidateParams` returns an error that starts with `AppsecMaxConnections`

#### Scenario: A subscriber's leftover is ignored
- **WHEN** `modsecEnabled` is false and `modsecMaxConnections` is 0
- **THEN** `ValidateParams` returns no error from that setting

### Requirement: Each WAF queue is opt-in
`Config` SHALL expose `AppsecQueueEnabled` (`appsecQueueEnabled`) and `ModsecQueueEnabled` (`modsecQueueEnabled`), and `CreateConfig` SHALL default both to `false`. Each one SHALL apply only to its own leg.

#### Scenario: Omitted means no queue
- **WHEN** both settings are omitted
- **THEN** neither WAF leg builds a queue

#### Scenario: One leg does not turn on the other
- **WHEN** only `modsecQueueEnabled` is true
- **THEN** the ModSec leg builds a queue and the AppSec leg does not

### Requirement: Enabled captcha requires a provider
When `captchaEnabled` is true, `ValidateParams` SHALL reject an empty `captchaProvider` in every `lapiMode` with `CaptchaProvider: cannot be empty when CaptchaEnabled is true`, before it checks the captcha keys. `New` SHALL then return a nil handler and that error. When `captchaEnabled` is false, an empty `captchaProvider` SHALL pass.

#### Scenario: Enabled captcha without a provider fails
- **WHEN** `captchaEnabled` is true and `captchaProvider` is empty
- **THEN** `ValidateParams` returns `CaptchaProvider: cannot be empty when CaptchaEnabled is true`
- **AND** `New` returns a nil handler

#### Scenario: Disabled captcha without a provider passes
- **WHEN** `captchaEnabled` is false and `captchaProvider` is empty
- **THEN** `ValidateParams` returns no error from the captcha checks

### Requirement: Captcha gate cookie domains are validated on the owner
When `captchaEnabled` is true, `ValidateParams` SHALL trim and lower-case each `captchaGateCookieDomains` entry, and SHALL return an error naming `CaptchaGateCookieDomains` for an entry that is then blank, has no dot, starts or ends with a dot, is an IP address, or is not a valid cookie domain (scheme, port, path, wildcard, comma, underscore or non-ASCII character). An empty list SHALL pass. When `captchaEnabled` is false, the setting SHALL be ignored.

#### Scenario: Valid list passes
- **WHEN** `captchaEnabled` is true and the list is `[example.com, " App.Example.ORG "]`
- **THEN** `ValidateParams` returns no error

#### Scenario: Empty or omitted list passes
- **WHEN** `captchaEnabled` is true and `captchaGateCookieDomains` is empty or omitted
- **THEN** `ValidateParams` returns no error

#### Scenario: Blank entry fails
- **WHEN** `captchaEnabled` is true and the list has the entry `""` or `"  "`
- **THEN** `ValidateParams` returns an error that names `CaptchaGateCookieDomains`

#### Scenario: Entry without a dot fails
- **WHEN** `captchaEnabled` is true and the list has the entry `localhost`
- **THEN** `ValidateParams` returns an error that names `CaptchaGateCookieDomains`

#### Scenario: Leading or trailing dot fails
- **WHEN** `captchaEnabled` is true and the list has the entry `.example.com` or `example.com.`
- **THEN** `ValidateParams` returns an error that names `CaptchaGateCookieDomains`

#### Scenario: IP address fails
- **WHEN** `captchaEnabled` is true and the list has the entry `192.0.2.1` or `2001:db8::1`
- **THEN** `ValidateParams` returns an error that names `CaptchaGateCookieDomains`

#### Scenario: Value that is not a bare domain fails
- **WHEN** `captchaEnabled` is true and the list has the entry `https://example.com`, `example.com:443`, `example.com/app`, `*.example.com`, `example.com,example.org`, `my_app.example.com` or `españa.example`
- **THEN** `ValidateParams` returns an error that names `CaptchaGateCookieDomains`

#### Scenario: Subscriber leftover is ignored
- **WHEN** `captchaEnabled` is false and the list has the entry `localhost`
- **THEN** `ValidateParams` does not fail from this rule
