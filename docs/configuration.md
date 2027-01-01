[Documentation](README.md) › Configuration

# Configuration reference

Every setting of the plugin, grouped by what it configures. Use your editor's search or the outline button at the top of this page on GitHub to jump to a setting.

- [Declare the plugin](#declare-the-plugin)
- [Use it in a middleware](#use-it-in-a-middleware)
- [Settings](#settings)
  - [Connections and sharing](#connections-and-sharing)
  - [Request handling](#request-handling)
  - [LAPI](#lapi)
  - [Redis cache](#redis-cache)
  - [AppSec](#appsec)
  - [ModSecurity](#modsecurity)
  - [Rate limit](#rate-limit)
  - [Captcha](#captcha)
  - [Logging](#logging)
- [Read a value from a file](#read-a-value-from-a-file)

## Declare the plugin

The Traefik static configuration declares the plugin, and the dynamic configuration uses it in a middleware.

```yaml
# Static configuration — download a release from the Traefik plugin catalog.
# Pick a tag from https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/releases

experimental:
  plugins:
    bouncer:
      moduleName: github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin
      version: vX.Y.Z
```

```yaml
# Static configuration — or load the sources from disk as a local plugin.
# Copy or bind-mount sources to ./plugins-local/src/github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin
# relative to the Traefik working directory (see Local mode in development.md).

experimental:
  localPlugins:
    bouncer:
      moduleName: github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin
```

Both load the plugin through Yaegi, Traefik's Go interpreter (see [Yaegi vs compiled](yaegi-vs-compiled.md)). For production, compile it into Traefik instead (see the warning in the [README](../README.md)). Local plugin layout: [Local mode](development.md#local-mode).

If you also load the original plugin (`github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin`) as `bouncer`, register this one under another name, for example `crowdsec`, and use `plugin.crowdsec` in the dynamic configuration. The examples in this repository use `bouncer`.

## Use it in a middleware

> You don't need to copy all these settings, only the ones you want to use.
> See the [examples](README.md#examples) for advanced usage.

```yaml
# Simplified dynamic configuration

http:
  routers:
    my-router:
      rule: host(`whoami.localhost`)
      service: service-foo
      entryPoints:
        - web
      middlewares:
        - crowdsec

  services:
    service-foo:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:5000

  middlewares:
    crowdsec:
      plugin:
        bouncer:
          bouncerEnabled: true
          lapiEnabled: true
          lapiHost: crowdsec:8080
          lapiKey: privateKey-foo
          lapiMode: stream
          logLevel: DEBUG
```

<details>
<summary>Full dynamic configuration, with every setting (except the <code>File</code> variants)</summary>

```yaml
# Full dynamic configuration

http:
  routers:
    my-router:
      rule: host(`whoami.localhost`)
      service: service-foo
      entryPoints:
        - web
      middlewares:
        - crowdsec

  services:
    service-foo:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:5000

  middlewares:
    crowdsec:
      plugin:
        bouncer:
          appsecBodyLimit: 10485760
          appsecBodyReadTimeout: 30s
          appsecEnabled: false
          appsecHost: crowdsec:7422
          appsecHttpTimeout: 1s
          appsecInstanceName: ""
          appsecKey: ""
          appsecMaxConnections: 128
          appsecPath: "/"
          appsecQueueEnabled: false
          appsecScheme: ""
          appsecTlsCertificateAuthority: ""
          appsecTlsClientCertificate: ""
          appsecTlsClientKey: ""
          appsecTlsInsecureVerify: false
          appsecUnhealthyBackOffPeriodSecs: 10
          bouncerAppsecBackOffAction: passthrough
          bouncerAppsecFailureAction: passthrough
          bouncerAppsecObserveOnly: false
          bouncerBanFilePath: /ban.html
          # captchaCustom*: only read with captchaProvider: custom
          captchaCustomChallengeUrl: ""
          captchaCustomJsUrl: ""
          captchaCustomKey: ""
          captchaCustomResponse: ""
          captchaCustomValidateBody: ""
          captchaCustomValidateUrl: ""
          # captchaEnterprise*: only read with captchaProvider: recaptcha-enterprise
          captchaEnterpriseAction: ""
          captchaEnterpriseApiKey: ""
          captchaEnterpriseKeyType: ""
          captchaEnterpriseMinScore: ""
          captchaEnterpriseProjectId: ""
          captchaEnterpriseScoreDelayMilliseconds: 1000
          captchaFilePath: /captcha.html
          captchaGateBindIp: true
          captchaGateMode: cookie
          captchaGateSecret: FIXME
          captchaGracePeriodSeconds: 86400
          captchaInstanceName: ""
          captchaProvider: hcaptcha
          # captchaRedis*: only read with captchaGateMode: ip
          captchaRedisBackOffAction: captcha
          captchaRedisDatabase: ""
          captchaRedisFailureAction: captcha
          captchaRedisHost: "redis-primary:6379"
          captchaRedisPassword: password
          captchaRedisUnhealthyBackOffPeriodSecs: 10
          captchaSecretKey: FIXME
          captchaSiteKey: FIXME
          captchaSiteverifyHttpTimeout: 10s
          bouncerClientTrustedIps:
            - 192.168.1.0/24
          bouncerActionRules:
            - name: decision-ban
              headers:
                X-Crowdsec-Decision: "^b$"
              action: [ban]
            - name: decision-captcha
              headers:
                X-Crowdsec-Decision: "^c$"
              action: [captcha]
          bouncerDecisionScopeHeaders: {}
            # Country: X-IPCountry    # key Country (any case) → ISO country matcher (CDN or geoenrich)
            # AS: CF-ASN             # key AS (any case) → ASN matcher
            # username: X-User       # any other key → trimmed exact match
          bouncerEnabled: true
          bouncerForwardedHeadersCustomName: X-Custom-Header
          bouncerForwardedHeadersInsecure: false
          bouncerForwardedHeadersTrustedIps:
            - 10.0.10.23/32
            - 10.0.20.0/24
          bouncerLapiBackOffAction: ban
          bouncerLapiFailureAction: ban
          bouncerLapiObserveOnly: false
          bouncerLapiRedisFailureAction: ban
          bouncerModsecBackOffAction: passthrough
          bouncerModsecFailureAction: passthrough
          bouncerModsecObserveOnly: false
          bouncerObserveOnly: false
          bouncerOriginBasedDecisionRemap:
            CAPI:
              ban: captcha
            lists:firehol_level1:
              ban: captcha
          bouncerRateLimitObserveOnly: false
          bouncerRemediationHeadersCustomName: cs-remediation
          bouncerRemediationStatusCode: 403
          bouncerTraceHeadersCustomName: X-Request-ID
          captchaEnabled: true
          lapiCapiMachineId: login
          lapiCapiPassword: password
          lapiCapiScenarios:
            - crowdsecurity/http-path-traversal-probing
            - crowdsecurity/http-xss-probing
            - crowdsecurity/http-generic-bf
          lapiDefaultDecisionSeconds: 60
          lapiEnabled: true
          lapiHost: crowdsec:8080
          lapiHttpTimeout: 2s
          lapiInstanceName: ""
          lapiKey: privateKey-foo
          lapiMaxConnections: 128
          lapiMetricsUpdateIntervalSeconds: 600
          lapiMode: live
          lapiOrigins: []
          lapiPath: "/"
          lapiRedisDatabase: "5"
          lapiRedisEnabled: false
          lapiRedisHost: "redis-primary:6379"
          lapiRedisPassword: password
          lapiRedisReadHosts:
            - "redis-replica-1:6379"
            - "redis-replica-2:6379"
          lapiRemediationFallback: ban
          lapiScenariosContaining: []
          lapiScenariosNotContaining: []
          lapiScheme: http
          lapiStreamScopes: []
          lapiStreamTimeout: 60s
          lapiTlsCertificateAuthority: |-
            -----BEGIN CERTIFICATE-----
            MIIEBzCCAu+gAwIBAgICEAAwDQYJKoZIhvcNAQELBQAwgZQxCzAJBgNVBAYTAlVT
            ...
            Q0veeNzBQXg1f/JxfeA39IDIX1kiCf71tGlT
            -----END CERTIFICATE-----
          lapiTlsClientCertificate: |-
            -----BEGIN CERTIFICATE-----
            MIIEHjCCAwagAwIBAgIUOBTs1eqkaAUcPplztUr2xRapvNAwDQYJKoZIhvcNAQEL
            ...
            RaXAnYYUVRblS1jmePemh388hFxbmrpG2pITx8B5FMULqHoj11o2Rl0gSV6tHIHz
            N2U=
            -----END CERTIFICATE-----
          lapiTlsClientKey: |-
            -----BEGIN RSA PRIVATE KEY-----
            MIIEogIBAAKCAQEAtYQnbJqifH+ZymePylDxGGLIuxzcAUU4/ajNj+qRAdI/Ux3d
            ...
            ic5cDRo6/VD3CS3MYzyBcibaGaV34nr0G/pI+KEqkYChzk/PZRA=
            -----END RSA PRIVATE KEY-----
          lapiTlsInsecureVerify: false
          lapiUnhealthyBackOffPeriodSecs: 10
          lapiUpdateIntervalSeconds: 60
          lapiUpdateMaxFailure: 0
          logFormat: common
          logLevel: DEBUG
          modsecBodyLimit: 8388608
          modsecBodyReadTimeout: 30s
          modsecEnabled: false
          modsecHttpTimeout: 10s
          modsecInstanceName: ""
          modsecMaxConnections: 128
          modsecQueueEnabled: false
          modsecUnhealthyBackOffPeriodSecs: 10
          modsecUrl: http://waf:8080
          rateLimitAlgorithm: slidingWindow
          rateLimitBackOffAction: passthrough
          rateLimitBuckets:
            - name: login
              method: "^POST$"
              path: "^/login$"
              requests: 5
              window: 1m
              key:
                - from: ip
          rateLimitEnabled: false
          rateLimitFailureAction: passthrough
          rateLimitInstanceName: ""
          rateLimitQuotaHeaders: false
          rateLimitRedisDatabase: ""
          rateLimitRedisHost: "redis-primary:6379"
          rateLimitRedisMaxConnections: 64
          rateLimitRedisPassword: password
          rateLimitResponseHeaders: true
          rateLimitStatusCode: 429
          rateLimitStore: redis
          rateLimitSyncRate: 200ms
          rateLimitUnhealthyBackOffPeriodSecs: 10
          reclaimGraceSeconds: 30
```

</details>

> [!WARNING]
> AppSec only receives the first 10 MB of a request body by default ([`appsecBodyLimit`](#appsecbodylimit)).

## Settings

Names are written as in YAML. In Docker labels, use the same names (`traefik.http.middlewares.<name>.plugin.bouncer.lapiKey=...`).

Timeouts (`appsecHttpTimeout`, `appsecBodyReadTimeout`, `captchaSiteverifyHttpTimeout`, `lapiHttpTimeout`, `lapiStreamTimeout`, `modsecHttpTimeout`, `modsecBodyReadTimeout`) are Go durations: a number with a unit, such as `500ms`, `2s`, `1.5s`, or `1m`. A number without a unit, `0`, or a negative value stops the middleware at startup with an error that names the setting.

The plugin checks the settings when Traefik loads the middleware. On an invalid value the middleware does not start, and the plugin logs `New:validateParams` at ERROR with the name of the setting (written `LapiKey` for `lapiKey`). A CA that is not valid PEM is the exception: the error is `failed parsing pem file`.

Secrets and certificates can also be read from a file: add `File` to the name (`lapiKey` → `lapiKeyFile`). If both are set, the file wins. See [Read a value from a file](#read-a-value-from-a-file).

### Connections and sharing

Which connections this middleware opens, and under which name it shares or reuses them. See [Share connections between routers](middleware-architecture.md).

#### `bouncerEnabled`

`bool` · default `false`

This middleware checks the requests of its router. When `false`, every request is let through (connections this middleware owns are still shared with others).

`bouncerEnabled` alone contacts nothing: each check also needs its connection, either opened here (`lapiEnabled`, `appsecEnabled`, ...) or named (`lapiInstanceName`, `appsecInstanceName`, ...). A router with `lapiKey` but neither `lapiEnabled` nor `lapiInstanceName` lets every client through without looking up decisions, and logs no error. With `bouncerEnabled: false`, an instance name, `lapiKey`, or `appsecKey` left on a middleware that does not open that connection stops it at startup.

#### `lapiEnabled`

`bool` · default `false`

This middleware connects to LAPI and shares the connection as `lapiInstanceName`.

#### `lapiInstanceName`

`string` · default the middleware name with its provider (`<middleware>@<provider>`, see [Share connections between routers](middleware-architecture.md)) when it connects, otherwise empty (no decision check)

Name under which the LAPI connection is shared, or which one to use. See [Share connections between routers](middleware-architecture.md).

#### `appsecEnabled`

`bool` · default `false`

This middleware connects to AppSec and shares the connection as `appsecInstanceName`. AppSec checks every request that passed the decision check, whatever the LAPI mode.

#### `appsecInstanceName`

`string` · default the middleware name with its provider (`<middleware>@<provider>`, see [Share connections between routers](middleware-architecture.md)) when it connects, otherwise empty (no AppSec)

Name under which the AppSec connection is shared, or which one to use. See [Share connections between routers](middleware-architecture.md).

#### `captchaEnabled`

`bool` · default `false`

This middleware sets up the captcha provider and shares it as `captchaInstanceName`. Required to serve captchas; `captchaProvider` alone is not enough.

#### `captchaInstanceName`

`string` · default the middleware name with its provider (`<middleware>@<provider>`, see [Share connections between routers](middleware-architecture.md)) when `captchaEnabled`, otherwise empty (captchas are served as bans)

Name under which the captcha provider is shared, or which one to use. See [Share connections between routers](middleware-architecture.md).

#### `modsecEnabled`

`bool` · default `false`

This middleware connects to the ModSecurity CRS sidecar and shares the connection as `modsecInstanceName`. See [ModSecurity (OWASP CRS)](modsecurity.md).

#### `modsecInstanceName`

`string` · default the middleware name with its provider (`<middleware>@<provider>`, see [Share connections between routers](middleware-architecture.md)) when it connects

Name under which the sidecar connection is shared, or which one to use. See [Share connections between routers](middleware-architecture.md).

#### `rateLimitEnabled`

`bool` · default `false`

Open the rate-limit Redis connection and share it, with `rateLimitBuckets` and the rest of the policy, as `rateLimitInstanceName`. With `bouncerEnabled`, the middleware also applies it to its own router. When `false`, the `rateLimit*` settings other than `rateLimitInstanceName` are not read or checked.

#### `rateLimitInstanceName`

`string` · default the middleware name with its provider (`<middleware>@<provider>`, see [Share connections between routers](middleware-architecture.md)) when `rateLimitEnabled`

On the middleware with `rateLimitEnabled`: the name its policy is shared as. On a middleware with `bouncerEnabled`: the policy this router applies, counted under this middleware's name. A middleware with neither `bouncerEnabled` nor `rateLimitEnabled` fails at startup when it sets it. See [Limit how often a client calls a route](rate-limit.md).

#### `reclaimGraceSeconds`

`int64` · default `30`

How long a LAPI, AppSec, ModSec, or rate-limit Redis connection stays open after no middleware uses it, so a Traefik config reload can reuse it instead of reconnecting. `0` closes it immediately. Only the first value loaded in the Traefik process applies.

### Request handling

What this router does with each request. These settings are per router, even when the connection is shared.

A `bouncer...FailureAction` or `bouncer...BackOffAction` set to `captcha` needs `captchaEnabled` or `captchaInstanceName` on the same middleware; without one the middleware does not start.

#### `bouncerActionRules`

`[]object` · default `[]`

Rules that, for matching requests, skip checks or force a ban or captcha. Each rule has a unique `name` (no `:`), conditions, and an `action` list.

- Conditions (all optional, all must match): `method`, `path`, `host`, `headers`, `cookies`. Values are regular expressions matched anywhere in the value, so anchor them (`^/health$`). Matching is case-sensitive: to ignore case, start the pattern with `(?i)` (`(?i)^/admin`, `(?i)bot`). `host` is matched against the host name in lower case, without the port and without a trailing dot, so `RULES.TEST.:443` reads `rules.test`; write the pattern in lower case or start it with `(?i)`. A rule must have at least one condition.
- A leading `!` negates any condition: `method: "!^POST$"`, `path: "!^/public/"`, `CF-IPCountry: "!^(ES|PT)$"`. Quote the value, because YAML reads an unquoted `!` as a tag. To match a value that starts with `!`, write `[!]`. When a header is repeated, a negated pattern matches only if none of its values match the expression.
- A missing header or cookie is matched as an empty value: `!^(ES|PT)$` matches a request without the header, `!^(ES|PT|)$` does not, and `^$` matches a header that is missing or empty. An empty pattern (`""`) means "is present". `.*` does not: it matches every request. At startup, a pattern without `!` that also matches an empty value logs WARN `crowdsec bouncer rule matches a missing value` with the rule `name` and the header or cookie in `key`. `^$` does not log it.
- Actions: `bypass` (skip LAPI, AppSec, and ModSec), `bypassLapi`, `bypassAppsec`, `bypassModsec`, `bypassCaptcha`, `bypassRateLimit` (skip only the [rate limit](rate-limit.md); `bypass` does not skip it), `captcha`, `ban`. `ban` must be the only action of its rule. `captcha` and `bypassCaptcha` cannot share a rule.
- Every matching rule applies. A `ban` applies immediately. A `captcha` is shown unless an earlier check answers first: a CrowdSec decision, the rate limit, or an AppSec ban. When a ban or a rate-limit answer wins, the plugin logs WARN `warnCaptchaSuperseded` with the `ip` and the rule `name`, once per request. A visitor who already solved a captcha is not asked again.
- A `bypass`, `bypassLapi`, `bypassAppsec`, `bypassModsec` or `bypassRateLimit` rule with a `path` only skips checks when the path can be read one way. If the request path has percent-encoding (`%2F`, `%20`...), `;`, `\`, `*`, or `.`, `..` or empty segments, the rule still applies its `captcha` but skips nothing. Some backends read such paths differently: Java servers read `/health/..;/admin` as `/admin`. Anchoring the pattern does not prevent this; this check does.
- `bypass*` rules never skip AppSec under `/crowdsec-internal/challenge/` (see [bot detection](appsec.md)).
- `bypassCaptcha` skips no check. Where a captcha would be served, the request goes through; bans still apply. It wins over a `captcha` action of another matching rule. Its `path` is matched as written, without the check of the previous point. See [Keep captchas off API routes](how-to/captcha-off-api-routes.md) for where it applies and where it does not.
- On a router that runs AppSec, a `headers` key in the `X-Crowdsec-Appsec-` namespace is rejected at startup: that router removes those headers from every request before rules are matched (see [AppSec](#appsec)).

```yaml
bouncerActionRules:
  - name: healthcheck
    path: "^/health$"
    action: [bypass]
  - name: no-waf-for-uploads
    method: "^POST$"
    path: "^/upload/"
    action: [bypassAppsec]
  - name: internal-host
    host: "^internal\\.example\\.com$"
    action: [bypass]
  - name: captcha-some-countries
    headers:
      CF-IPCountry: "^(CN|RU|KP)$"
    action: [captcha]
  - name: api-no-captcha
    path: "^/api/"
    action: [bypassCaptcha]
```

To try the rules out, see [Test a ban or a captcha](how-to/test-ban-or-captcha.md).

#### `bouncerAppsecBackOffAction`

`string` · default `passthrough`

What to do while the AppSec backoff gate skips AppSec (`appsecUnhealthyBackOffPeriodSecs`): `passthrough`, `ban`, or `captcha`. AppSec is not called. Per router: two routers on the same AppSec connection share the gate and can answer differently. Verdict header `a=ban,r=appsec-backoff` or `a=captcha,r=appsec-backoff`. `captcha` needs a captcha instance on this router. See [When a WAF is down](failure-modes.md#when-a-waf-is-down-failure-action-and-backoff).

#### `bouncerAppsecFailureAction`

`string` · default `passthrough`

What to do when AppSec cannot give an answer (unreachable, HTTP 500, an unexpected status, a response that cannot be read, or no connection published yet): `passthrough`, `ban`, or `captcha`. It also applies when AppSec rejects the API key (HTTP 401): with the default `passthrough`, a wrong key lets every request through uninspected, and the only sign is the WARN `Remediation component is not authenticated.` It does not cover the client's own body: a body that does not arrive within [`appsecBodyReadTimeout`](#appsecbodyreadtimeout) gets HTTP 400, and one that is cut or cannot be read gets HTTP 499 or 400, whatever this action says (see [The request body](how-it-works.md#the-request-body)). While the backoff gate skips AppSec, [`bouncerAppsecBackOffAction`](#bouncerappsecbackoffaction) applies instead. See [Choose what happens when CrowdSec is down](how-to/crowdsec-down.md).

#### `bouncerAppsecObserveOnly`

`bool` · default `false`

Observe AppSec: every request is queried, and a ban, a captcha or a bot challenge is reported in the verdict header and not served. `bouncerAppsecFailureAction` and `bouncerAppsecBackOffAction` are reported the same way. CrowdSec still raises the alerts of AppSec and can ban the visitor for them, see the warning in [`bouncerObserveOnly`](#bouncerobserveonly). Per router: another router that uses the same `appsecInstanceName` keeps its own mode. See [`bouncerObserveOnly`](#bouncerobserveonly).

#### `bouncerBanFilePath`

`string` · default `""`

Path to the ban page. Empty means no page (status code only), and the plugin logs `crowdsec bouncer ban template unavailable` at WARN with `reason` `empty` at startup. Content-Type is inferred from the extension. When the path is set but the file cannot be read or is not a valid template, the plugin still starts, logs the same message at ERROR with `reason` `unloadable`, and serves each ban as the status code with an empty body. See [Put a request id on the ban page](how-to/request-id-on-ban-page.md) for the template fields.

#### `bouncerClientTrustedIps`

`[]string` · default `[]`

Client IPs or ranges that skip all checks, the rate limit, AppSec, and ModSec included (LAN, VPN). See [Let a LAN or VPN through](how-to/trusted-ips.md).

#### `bouncerDecisionScopeHeaders`

`map[string]string` · default `{}`

Maps a CrowdSec scope (country, AS, or any custom one) to the request header holding its value, for example `Country: CF-IPCountry`. Use a header that your proxy or CDN sets: a client that can send it chooses its own country. `Ip` and `Range` are not accepted (startup fails); they always use the client IP. In `stream`, the middleware that connects to LAPI must also download the scope, see [`lapiStreamScopes`](#lapistreamscopes). See [Match a country or an ASN](how-to/country-or-asn.md) and [Decisions](decisions.md#what-a-decision-is). On a router that runs AppSec, no header name in the `X-Crowdsec-Appsec-` namespace is accepted here (startup fails), because that router removes those headers from every request (see [AppSec](#appsec)).

#### `bouncerForwardedHeadersCustomName`

`string` · default `"X-Forwarded-For"`

Header holding the real client IP. Only read when the connection comes from an IP in `bouncerForwardedHeadersTrustedIps`. For `X-Forwarded-For`, trusted proxy IPs are skipped from right to left and the first other address is used. Use `X-Real-Ip` only if your front proxy (e.g. nginx or HAProxy) sets it: Traefik fills it in with the connecting IP when missing, so behind Cloudflare it would hold Cloudflare's address. Behind Cloudflare, use `CF-Connecting-IP`. On a router that runs AppSec, no header name in the `X-Crowdsec-Appsec-` namespace is accepted here (startup fails), because that router removes those headers from every request (see [AppSec](#appsec)).

#### `bouncerForwardedHeadersInsecure`

`bool` · default `false`

Trust the header from any connection, as a single address; `bouncerForwardedHeadersTrustedIps` is not used. With the default header name (`bouncerForwardedHeadersCustomName` unset or `X-Forwarded-For`), the plugin reads `X-Real-Ip` instead; set another name to read another header. When the header is missing, the connecting IP is used. A value that is not one IP address, such as a comma-separated list, gets HTTP 502. Only safe when Traefik's entrypoint already restricts forwarded headers with `forwardedHeaders.trustedIPs`. Otherwise any visitor can choose the IP the plugin checks.

#### `bouncerForwardedHeadersTrustedIps`

`[]string` · default `[]`

IPs or ranges of the proxies in front of Traefik (for example Cloudflare's ranges). The forwarded header is only used when the connection comes from one of them; when empty, the connecting IP is used. Do not use a catch-all such as `0.0.0.0/0`: every address in the header is then treated as a proxy and the plugin silently falls back to the connecting IP. On a private network you can list private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), as long as real clients are not in them. See [Remediate the visitor, not the proxy](how-to/behind-proxy.md).

#### `bouncerLapiBackOffAction`

`string` · default `ban`

What to do in `live` and `none` while the LAPI backoff gate skips LAPI (`lapiUnhealthyBackOffPeriodSecs`): `ban`, `passthrough`, or `captcha`. LAPI is not called and nothing is cached. Per router. Verdict header `a=ban,r=lapi-backoff` or `a=captcha,r=lapi-backoff`. Ignored in `stream` and `alone`. A router with `bouncerLapiFailureAction: passthrough` and this default logs a WARN at startup: set this to `passthrough` too to let requests through for the whole outage. See [LAPI](failure-modes.md#lapi).

#### `bouncerLapiFailureAction`

`string` · default `ban`

What to do when LAPI cannot give an answer: `ban`, `passthrough`, or `captcha`. This includes an `lapiInstanceName` that no loaded middleware shares, so with the default a misspelled name bans every visitor. In `live` and `none`, this also applies when a country, AS, or other header-scope lookup fails, and [`bouncerLapiBackOffAction`](#bouncerlapibackoffaction) applies instead while the backoff gate skips LAPI. See [Choose what happens when CrowdSec is down](how-to/crowdsec-down.md).

#### `bouncerModsecBackOffAction`

`string` · default `passthrough`

What to do while the ModSec backoff gate skips the sidecar (`modsecUnhealthyBackOffPeriodSecs`): `passthrough`, `ban`, or `captcha`, as for AppSec. The sidecar is not called. Per router. Verdict header `a=ban,r=modsec-backoff` or `a=captcha,r=modsec-backoff`. See [When a WAF is down](failure-modes.md#when-a-waf-is-down-failure-action-and-backoff).

#### `bouncerLapiObserveOnly`

`bool` · default `false`

Observe LAPI: decisions are looked up, and their bans and captchas are reported in the verdict header and not served. `bouncerLapiFailureAction`, `bouncerLapiBackOffAction` and `bouncerLapiRedisFailureAction` are reported the same way. Per router: another router that uses the same `lapiInstanceName` keeps its own mode. See [`bouncerObserveOnly`](#bouncerobserveonly).

#### `bouncerLapiRedisFailureAction`

`string` · default `ban`

What to do when the LAPI Redis cache cannot be read: `ban`, `passthrough`, or `captcha`. Every failure counts: Redis cannot be reached, answers in more than about 1 second, or answers with an error (TLS rejected, wrong or missing password). `passthrough` skips the LAPI check and the request goes on to the next checks. `bouncerLapiFailureAction` does not apply. See [The LAPI Redis cache](failure-modes.md#the-lapi-redis-cache).

#### `bouncerModsecFailureAction`

`string` · default `passthrough`

What to do when the ModSecurity sidecar gives no verdict (5xx, timeout, unreachable, or no connection published yet): `passthrough`, `ban`, or `captcha`, as for AppSec. A body without `Content-Length` is read and inspected like any other, under [`modsecBodyReadTimeout`](#modsecbodyreadtimeout), so leaving out `Content-Length` never skips CRS; a body that does not arrive in time gets HTTP 400, not this action. While the backoff gate skips the sidecar, [`bouncerModsecBackOffAction`](#bouncermodsecbackoffaction) applies instead. A 3xx or 4xx from the sidecar is a block, not a failure. See [When a WAF is down](failure-modes.md#when-a-waf-is-down-failure-action-and-backoff).

#### `bouncerModsecObserveOnly`

`bool` · default `false`

Observe ModSec: the sidecar inspects every request, and its blocks are reported in the verdict header and not served. `bouncerModsecFailureAction` and `bouncerModsecBackOffAction` are reported the same way. A body over [`modsecBodyLimit`](#modsecbodylimit) goes on to your application without inspection, with `a=error,r=body-too-large` and `m=observe`. When CrowdSec reads the log of the sidecar, it can still ban the visitor for what CRS finds, see the warning in [`bouncerObserveOnly`](#bouncerobserveonly). Per router: another router that uses the same `modsecInstanceName` keeps its own mode. See [`bouncerObserveOnly`](#bouncerobserveonly).

#### `bouncerObserveOnly`

`bool` · default `false`

Evaluate every request and stop none. LAPI, the rate limit, AppSec and ModSec run as usual, and so do the `ban` and `captcha` rules of [`bouncerActionRules`](#bounceractionrules), but no ban, captcha, challenge or rate-limit answer is served, failure and backoff actions included: the request goes on to your application. The [verdict header](#bouncerremediationheaderscustomname) says what would have been done and ends with `m=observe`; without a header name, observed verdicts are reported nowhere. Observed verdicts are not counted as dropped in the CrowdSec metrics. At startup, WARN `crowdsec bouncer observe only` lists in `observed` what the router observes.

To observe one check and enforce the others, use [`bouncerLapiObserveOnly`](#bouncerlapiobserveonly), [`bouncerRateLimitObserveOnly`](#bouncerratelimitobserveonly), [`bouncerAppsecObserveOnly`](#bouncerappsecobserveonly) or [`bouncerModsecObserveOnly`](#bouncermodsecobserveonly). With `bouncerObserveOnly: true` their value does not matter. See [Observe before enforcing](how-to/observe-before-enforcing.md).

> [!WARNING]
> **Observing AppSec or ModSec does not stop CrowdSec from banning the visitor.** AppSec raises its alerts as usual, and so does ModSec when CrowdSec [reads its log](modsecurity.md). A CrowdSec scenario can turn them into a ban. LAPI then hands out that ban, and every router or bouncer that enforces LAPI decisions blocks the visitor, this router included when its LAPI check enforces.

These answers stay in every mode, because the request cannot go to your application or the client is gone: HTTP 400 for a body that [missed its read deadline](how-to/streaming-request-bodies.md) or could not be read, HTTP 499 for a client that disconnected, HTTP 302 to the same page for a captcha form that was open before the router observed (`a=captcha,r=unchecked`), and HTTP 404 under `/crowdsec-internal/challenge/` when AppSec does not answer the request itself.

#### `bouncerOriginBasedDecisionRemap`

`map[string]map[string]string` · default `{}`

Turn bans or captchas from specific origins into a captcha or a pass on this router. The outer key is the decision's origin (`CAPI`, `lists` for every blocklist, or `lists:<name>` for one), matched with its exact case. Inside it, `ban` maps to `captcha` or `pass`, and `captcha` maps to `pass`; any other pair, or an origin with no pairs, stops the middleware at startup. See [Show a community ban as a captcha](how-to/community-ban-as-captcha.md). To leave decisions out of the connection altogether, for every router that uses it, see [`lapiOrigins`](#lapiorigins).

#### `bouncerRateLimitObserveOnly`

`bool` · default `false`

Observe the rate limit: requests are counted as usual, and the answer of a bucket over its limit is reported in the verdict header and not served, without `Retry-After` or the `X-RateLimit-*` headers of `rateLimitQuotaHeaders`. `rateLimitFailureAction` and `rateLimitBackOffAction` are reported the same way. Read on the router, not on the middleware that only holds the policy. Per router: another router that uses the same `rateLimitInstanceName` keeps its own mode. See [`bouncerObserveOnly`](#bouncerobserveonly).

#### `bouncerRemediationHeadersCustomName`

`string` · default `""`

Response header that every response of the router carries, with the verdict, its reason, and the state of each check (`l` for LAPI, `rl` for the rate limit, `as` for AppSec, `ms` for ModSec): `a=ban,r=lapi,o=CAPI,l=block`, or `a=pass,l=ok,rl=ok,as=fail,as-r=down,ms=ok` for a request that AppSec let through because it was down. The names of the [`bouncerActionRules`](#bounceractionrules) that matched come in `rules`. Empty disables it. Use a name that neither your application nor the ModSecurity sidecar sends. See [See the verdict in access logs](how-to/verdict-in-access-logs.md).

The header reaches the visitor, so it shows which protections exist and which are down. It can also be [kept in the access log only](how-to/verdict-in-access-logs.md#keep-the-header-in-the-log-and-hide-it-from-visitors).

#### `bouncerRemediationStatusCode`

`int` · default `403`

HTTP status for a ban from the LAPI, a failure or backoff action, or an action rule. From `100` to `599`; use `200` or more, because a 1xx status is not a final answer. It does not set the status of an AppSec ban. An AppSec ban is answered with the `http_status` of the AppSec response when it is between 200 and 599. CrowdSec sets that value to 403 unless `user_blocked_http_code` or [SetReturnCode()](https://docs.crowdsec.net/docs/appsec/hooks/#on_match) changes it, and to 429 for a `RateLimit()` block (CrowdSec 1.8.2+). To change the status of AppSec bans, set `user_blocked_http_code` in the CrowdSec appsec-config. This value applies only when the AppSec response has no valid `http_status`. A 204 or 304 status is sent without the ban page.

A ban never carries `Retry-After`, not even with 429: the time left on a CrowdSec decision is not a retry time (another decision can outlast it, and an operator can delete it early). Only a rate-limit bucket answer sends `Retry-After` (`rateLimitResponseHeaders`).

#### `bouncerTraceHeadersCustomName`

`string` · default `""`

Request header that carries a request id. Its first value, when it is 1 to 200 letters, digits, `_`, `.`, `:`, or `-`, is copied into the ban page as `{{ .TraceID }}` and, on a router that runs AppSec, sent to AppSec as `X-Crowdsec-Appsec-Transaction-Id`, which CrowdSec logs as the request's `request_uuid`. Any other value is left out of both, and CrowdSec generates its own id. The header must be set by a trusted proxy or CDN: a client that can send it chooses the `request_uuid`. On a router that runs AppSec, no header name in the `X-Crowdsec-Appsec-` namespace is accepted here (startup fails), because that router removes those headers from every request (see [AppSec](#appsec)). See [Put a request id on the ban page](how-to/request-id-on-ban-page.md).

### LAPI

How the middleware that connects to LAPI (`lapiEnabled: true`) reaches it and keeps decisions. See [LAPI modes](decisions.md#which-mode-to-use) and [Connect to CrowdSec](connect-to-crowdsec.md).

#### `lapiHost`

`string` · default `"crowdsec:8080"`

LAPI host and port, without scheme or path. Ignored in `alone`.

#### `lapiKey`

`string` · default `""`

Bouncer API key for LAPI. Required with `lapiEnabled`, except in `alone` or when `lapiTlsClientCertificate` and `lapiTlsClientKey` authenticate the bouncer over HTTPS. Letters, digits, spaces and ``!#$%&'*+,-.^_`|~=/`` are accepted; any other character stops the middleware at startup. See [Generate a LAPI key](connect-to-crowdsec.md#generate-a-lapi-key).

#### `lapiMode`

`string` · default `live`

`stream`, `live`, `none`, or `alone`. See [LAPI modes](decisions.md#which-mode-to-use).

#### `lapiPath`

`string` · default `"/"`

Path appended to `lapiHost`, for a LAPI behind a reverse proxy. The trailing `/` is optional: `/lapi` and `/lapi/` both call `/lapi/v1/decisions`. An empty value means `/`. Ignored in `alone`.

#### `lapiScheme`

`string` · default `http`

`http` or `https`. The `lapiTls...` settings are only used with `https`. Ignored in `alone`. See [Use HTTPS to communicate with LAPI](connect-to-crowdsec.md#use-https-to-communicate-with-lapi).

#### `lapiHttpTimeout`

`string` (Go duration) · default `2s`

Timeout of one LAPI lookup on the request path: the `live` and `none` lookups. A lookup that takes longer fails and gets [`bouncerLapiFailureAction`](#bouncerlapifailureaction). Must be more than `0`. Background calls use [`lapiStreamTimeout`](#lapistreamtimeout).

#### `lapiMaxConnections`

`int64` · default `128`

Most connections open to LAPI at once, all of them kept for reuse. When they are all busy, the next lookup waits, within `lapiHttpTimeout`. Must be at least `1`. See [Connections and load](connections.md).

#### `lapiStreamTimeout`

`string` (Go duration) · default `60s`

Timeout of one LAPI or CAPI call made in the background: each `stream` pull (the first one after startup included), the CAPI login and downloads in `alone`, and the usage-metrics push. Must be more than `0`. Keep it above the time a full stream download takes; request-path lookups use [`lapiHttpTimeout`](#lapihttptimeout).

#### `lapiUpdateIntervalSeconds`

`int64` · default `60`

Seconds between decision refreshes in `stream`, at least `1`. A new or deleted decision takes up to this long to apply. Fixed to `7200` in `alone`. After a failed refresh, the next one is 60 seconds later, or one interval if that is shorter.

#### `lapiUpdateMaxFailure`

`int64` · default `0`

`stream` and `alone` only. Number of failed refreshes tolerated before `bouncerLapiFailureAction` applies to clients without a known decision. `0` reacts on the first failure; `-1` never. Known decisions keep applying. In `live` and `none` it has no effect: `bouncerLapiFailureAction` applies on the first failed lookup, then the backoff gate (`lapiUnhealthyBackOffPeriodSecs`) takes over. To let traffic through while LAPI is down there, use `bouncerLapiFailureAction: passthrough` and `bouncerLapiBackOffAction: passthrough`. See [Choose what happens when CrowdSec is down](how-to/crowdsec-down.md).

#### `lapiDefaultDecisionSeconds`

`int64` · default `60`

`live` only. How long a LAPI answer is cached, at most; a decision that ends sooner is cached until it ends. "No decision" is cached too, so a new ban can take this long to reach a client that was just allowed. Must be at least `1`. Unlike the rest of this section, it is read on each router with `bouncerEnabled`, not on the middleware that connects.

#### `lapiRemediationFallback`

`string` · default `ban`

What to do with a LAPI decision whose type is neither `ban` nor `captcha` (for example `throttle`): `ban` stores it as a ban, `captcha` stores it as a captcha, `ignore` neither stores it nor lets a deleted decision of that type remove anything. `ban` and `captcha` decisions are not affected. Set it on the middleware that connects to LAPI. A captcha on a router without captcha serves the ban page, as for any captcha decision. This is not [`bouncerLapiFailureAction`](#bouncerlapifailureaction), which decides what to do when LAPI cannot answer. See [Decisions](decisions.md#what-a-decision-is).

#### `lapiUnhealthyBackOffPeriodSecs`

`int64` · default `10`

`live` and `none` only. Cooldown in seconds of the LAPI backoff gate. After 5 live lookups in a row that LAPI does not answer (timeout, refused connection, 5xx, or 429; a 401 or 403 does not count), or failures above about 30% of lookups, LAPI is not called for this long and lookups get each router's [`bouncerLapiBackOffAction`](#bouncerlapibackoffaction) (default `ban`) at once, instead of waiting up to `lapiHttpTimeout` each. `0` turns the gate off: every lookup calls LAPI. Must be `0` or more. Set on the middleware that connects to LAPI; ignored in `stream` and `alone`. See [LAPI](failure-modes.md#lapi).

#### `lapiStreamScopes`

`[]string` · default empty

Extra decision scopes to download in `stream` (`country`, `as`, …). IP and range decisions are always included. Set it on the middleware that connects to LAPI. See [Match a country or an ASN](how-to/country-or-asn.md).

#### `lapiOrigins`

`[]string` · default empty

Ask LAPI only for decisions of these origins. Empty asks for every origin. CrowdSec's origins are `cscli`, `crowdsec`, `console`, `cscli-import`, `lists` (every blocklist), `CAPI` (community blocklist) and `remediation_sync`; they can be written in any case. A CrowdSec profile that sets its own origin stores it as `crowdsec/<name>`: write that one exactly. Any other value is sent as written, matches only an identical origin, and logs one warning when the connection opens.

```yaml
lapiOrigins:
  - crowdsec
  - cscli
```

`lists:<name>` stops the middleware at startup, because LAPI stores every blocklist under the origin `lists`. To take a single blocklist, set `lapiOrigins` to `lists` and [`lapiScenariosContaining`](#lapiscenarioscontaining) to the name of the list. The scenario filter applies to every selected origin, so this fits a connection that only needs that blocklist.

`lapiOrigins`, `lapiScenariosContaining` and `lapiScenariosNotContaining` are the decision filters of a LAPI connection:

- **Where.** Set them on the middleware that connects to LAPI, in `stream`, `live` or `none`. They apply to every router that uses the connection. `alone` ignores them and logs one warning when the connection opens.
- **How they combine.** A decision must pass all the filters that are set. Within one list, any of the words is enough.
- **Values.** An entry can hold several words separated by commas. Spaces around a word and empty words are ignored.
- **Not the same as [`bouncerOriginBasedDecisionRemap`](#bounceroriginbaseddecisionremap).** The filters choose which decisions the connection gets. The remap chooses what one router does with a decision the connection already has.
- **Two connections with different filters** to the same CrowdSec need [one bouncer key each](middleware-architecture.md#several-lapi-streams-or-crowdsec-engines) in `stream`.

In `stream`, LAPI sends only the longest decision for each combination of scope, value and type, and it picks that one before it applies the filters. A `stream` connection with filters logs one warning about this when it opens. This has three effects:

- A longer decision that the filters leave out hides a shorter one that they select. With `lapiOrigins: [cscli]`, an IP banned for 1 hour by `cscli` and for 24 hours by `CAPI` is not blocked.
- When the longer decision is deleted, the shorter one arrives only with the next full download: when a connection starts with an empty list, or when LAPI answers again after more failed refreshes than [`lapiUpdateMaxFailure`](#lapiupdatemaxfailure) tolerates.
- When a selected decision is deleted while a longer one that the filters leave out is active, LAPI does not report the deletion, and the selected decision stays enforced until it ends.

Use `live` or `none` when this matters: there LAPI returns every active decision that passes the filters. The limit belongs to LAPI ([crowdsecurity/crowdsec#3373](https://github.com/crowdsecurity/crowdsec/issues/3373)).

#### `lapiScenariosContaining`

`[]string` · default empty

Ask LAPI only for decisions whose scenario contains at least one of these words, in any case: `http` selects `crowdsecurity/http-probing`. For a blocklist decision the scenario is the name of the list. Empty asks for every scenario. See [`lapiOrigins`](#lapiorigins) for what the decision filters have in common and their limits in `stream`.

#### `lapiScenariosNotContaining`

`[]string` · default empty

Leave out decisions whose scenario contains any of these words, in any case. Empty leaves out nothing. See [`lapiOrigins`](#lapiorigins) for what the decision filters have in common and their limits in `stream`.

#### `lapiMetricsUpdateIntervalSeconds`

`int64` · default `600`

Seconds between metrics reports to LAPI. `0` disables metrics. See [CrowdSec metrics](how-to/metrics.md).

#### `lapiTlsCertificateAuthority`

`string` · default `""`

PEM CA that signed LAPI's certificate. Empty uses the system trust store.

#### `lapiTlsClientCertificate`

`string` · default `""`

PEM client certificate of the bouncer.

#### `lapiTlsClientKey`

`string` · default `""`

PEM client private key of the bouncer.

#### `lapiTlsInsecureVerify`

`bool` · default `false`

Do not verify LAPI's certificate. Not for production.

#### `lapiCapiMachineId`

`string` · no default

`alone` only. CAPI login.

#### `lapiCapiPassword`

`string` · no default

`alone` only. CAPI password.

#### `lapiCapiScenarios`

`[]string` · no default

`alone` only. CAPI scenarios.

### Redis cache

Only useful in `live` mode with several Traefik replicas. These settings are read on the middleware that connects to LAPI. The plugin connects to Redis over plain TCP; it has no setting for TLS. See [Cache](decisions.md#cache) and [examples/redis-cache](../examples/redis-cache/README.md).

#### `lapiRedisEnabled`

`bool` · default `false`

Use Redis instead of memory for the cache.

#### `lapiRedisHost`

`string` · default `"redis:6379"`

Redis primary, `host:port`.

#### `lapiRedisReadHosts`

`[]string` · default `[]`

Redis replicas for reads, used in turn. Defaults to `lapiRedisHost`. Reads do not fall back to the primary, so an outage of the replicas blocks requests (see [`bouncerLapiRedisFailureAction`](#bouncerlapiredisfailureaction)) even if the primary is up.

#### `lapiRedisPassword`

`string` · default `""`

Redis password.

#### `lapiRedisDatabase`

`string` · default `""`

Redis database.

### AppSec

How the middleware that connects to AppSec (`appsecEnabled: true`) reaches it. See [AppSec](appsec.md).

A router that runs AppSec (`bouncerEnabled` with `appsecEnabled` or `appsecInstanceName`) removes every client header whose name starts with `X-Crowdsec-Appsec-` (any casing) from each request, before any check. Neither AppSec nor ModSec nor the backend receives such a header, so a client cannot choose a CrowdSec AppSec field such as the transaction id. The only `X-Crowdsec-Appsec-*` headers AppSec receives are the ones the plugin sets. Routers without AppSec pass those headers through.

#### `appsecHost`

`string` · default `"crowdsec:7422"`

AppSec host and port.

#### `appsecKey`

`string` · default `""`

AppSec API key: a bouncer key, as for LAPI. Defaults to the `lapiKey` of the same middleware; set it when another middleware connects to LAPI.

#### `appsecPath`

`string` · default `"/"`

Path appended to `appsecHost`.

#### `appsecScheme`

`string` · default `""`

`http` or `https`. Defaults to the `lapiScheme` of the same middleware, or to `https` when its `lapiMode` is `alone`. Only the scheme is inherited: the `lapiTls...` settings do not apply to AppSec, use `appsecTls...`. See [Use HTTPS to communicate with AppSec](connect-to-crowdsec.md#use-https-to-communicate-with-appsec).

#### `appsecHttpTimeout`

`string` (Go duration) · default `2s`

Timeout of one AppSec call. Must be more than `0`. For example, `500ms` with `bouncerAppsecFailureAction: passthrough` lets requests through after half a second if AppSec hangs.

#### `appsecMaxConnections`

`int64` · default `128`

Most connections open to AppSec at once, all of them kept for reuse. When they are all busy, the next request waits, within `appsecHttpTimeout`. Must be at least `1`. See [Connections and load](connections.md).

#### `appsecQueueEnabled`

`bool` · default `false`

When every connection to AppSec is busy, keep the waiting requests in a queue the plugin manages. A client that disconnects while it waits leaves the queue, so AppSec does not inspect a request nobody waits for. When it is `false`, requests wait for a free connection all the same, but those of clients that left are still inspected. It only helps when AppSec is saturated. See [Connections and load](connections.md).

**Recommended: `true`, but only when the plugin runs on Yaegi v2 (`experimental.defaultRuntimeVersion: v2`) or compiled into Traefik.**

> [!WARNING]
> Leave it `false` on Yaegi v1, the default runtime of Traefik v3.8. With more than one queue in the same Traefik, requests can hang forever.

#### `appsecBodyLimit`

`int64` · default `10485760` (10 MB)

Send at most this many bytes of the request body to AppSec. `0` or a negative value means the default 10 MB; there is no unlimited value. The bytes past the limit still reach your application, uninspected, also when your application starts its response before it has read the whole body (for example an echo or a streaming upload endpoint). That case is measured over HTTP/1.1 and HTTP/2, not HTTP/3. Only POST, PUT, PATCH, and DELETE bodies are sent, with or without `Content-Length`. `/crowdsec-internal/challenge/submit` must reach AppSec with the full form. The default 10MB is enough. A smaller positive limit cuts the proof short.

#### `appsecBodyReadTimeout`

`string` (Go duration) · default `30s`

Total time AppSec waits to receive a request body that has no `Content-Length` (HTTP/1.1 chunked, or HTTP/2 and HTTP/3 without the header), up to [`appsecBodyLimit`](#appsecbodylimit). Must be more than `0`. A body that has not ended, or reached the limit, by then is blocked with HTTP 400 and the verdict header `a=error,r=body-read-timeout`, whatever [`bouncerAppsecFailureAction`](#bouncerappsecfailureaction) says, and AppSec is not called. Bodies with a `Content-Length` are not affected. With the defaults, a client must send 10 MB in 30 s, about 2.8 Mbit/s. A body that never ends and stays under the limit (gRPC client or bidirectional streaming, Connect streaming) is blocked when the timeout fires: exclude those routes with a `bypassAppsec` rule, see [Run streaming request bodies through the WAF legs](how-to/streaming-request-bodies.md). An endless upload that sends more than `appsecBodyLimit` in time is not blocked: AppSec inspects the first bytes and the rest reaches your application.

With ModSec on the same router, a body AppSec read whole is not read again. When [`modsecBodyLimit`](#modsecbodylimit) is larger than `appsecBodyLimit`, ModSec reads the rest under its own [`modsecBodyReadTimeout`](#modsecbodyreadtimeout), so the longest wait is the sum of both timeouts.

Use Traefik v3.7.17 or later for the HTTP/1.1 cut: from v3.7.17 a stalled HTTP/1.1 body is blocked when the timeout fires, while on Traefik v3.7.11 and v3.7.16 the block only arrives when the client ends its body (measured). This applies to `modsecBodyReadTimeout` as well. See [How fast the block arrives](how-to/streaming-request-bodies.md#how-fast-the-block-arrives).

#### `appsecTlsCertificateAuthority`

`string` · default `""`

PEM CA that signed AppSec's certificate. Empty uses the system trust store.

#### `appsecTlsClientCertificate`

`string` · default `""`

PEM client certificate presented to AppSec. Used with `appsecTlsClientKey`.

#### `appsecTlsClientKey`

`string` · default `""`

PEM client private key presented to AppSec.

#### `appsecTlsInsecureVerify`

`bool` · default `false`

Do not verify AppSec's certificate. Not for production.

#### `appsecUnhealthyBackOffPeriodSecs`

`int64` · default `10`

Cooldown in seconds of the AppSec backoff gate. After 5 AppSec failures in a row (or failures above about 30% of requests), AppSec is skipped for this long: requests get each router's [`bouncerAppsecBackOffAction`](#bouncerappsecbackoffaction) (default `passthrough`), not `bouncerAppsecFailureAction`. `0` turns the gate off, so every request calls AppSec and every failure gets the failure action. Set on the middleware that connects to AppSec. See [When a WAF is down](failure-modes.md#when-a-waf-is-down-failure-action-and-backoff).

### ModSecurity

How the middleware that connects to the sidecar (`modsecEnabled: true`) reaches it. The sidecar runs ModSecurity or Coraza; the settings are the same. The failure action is per router: [`bouncerModsecFailureAction`](#bouncermodsecfailureaction). See [ModSecurity (OWASP CRS)](modsecurity.md).

#### `modsecUrl`

`string` · no default

Absolute `http` or `https` URL of the inspect-only sidecar, for example `http://waf:8080`. Required when `modsecEnabled` is true. The request path and query are appended to it, so it must not have a query or fragment of its own. It must not have a user or password either (`http://user:pass@waf`).

With `https`, the certificate of the sidecar is checked against the system trust store of the Traefik container. There is no setting for a private CA, a client certificate, or skipping the check. A certificate that is not trusted counts as a failure, so the default `bouncerModsecFailureAction: passthrough` lets requests through without CRS.

#### `modsecHttpTimeout`

`string` (Go duration) · default `10s`

Timeout of one sidecar call. Must be more than `0`. CRS can take seconds on a large body; a timeout is a failure, not an allow.

#### `modsecMaxConnections`

`int64` · default `128`

Most connections open to the sidecar at once, all of them kept for reuse, so also the most requests it inspects at once. Over HTTP/2 requests share connections, and only [`modsecQueueEnabled`](#modsecqueueenabled) limits the inspections. At the limit, the next request waits, within `modsecHttpTimeout`. Must be at least `1`. See [Connections and load](connections.md).

#### `modsecQueueEnabled`

`bool` · default `false`

When every connection to ModSecurity is busy, keep the waiting requests in a queue the plugin manages. A client that disconnects while it waits leaves the queue, so ModSecurity does not inspect a request nobody waits for. It also makes `modsecMaxConnections` limit the inspections at once over HTTP/2. When it is `false`, requests wait for a free connection all the same, but those of clients that left are still inspected. It only helps when ModSecurity is saturated. See [Connections and load](connections.md).

**Recommended: `true`, but only when the plugin runs on Yaegi v2 (`experimental.defaultRuntimeVersion: v2`) or compiled into Traefik.**

> [!WARNING]
> Leave it `false` on Yaegi v1, the default runtime of Traefik v3.8. With more than one queue in the same Traefik, requests can hang forever.

#### `modsecBodyLimit`

`int64` · default `8388608` (8 MiB)

Largest request body sent to the ModSecurity sidecar. A larger body gets HTTP 413 and the sidecar is not called. The whole body is held in memory, so there is no unlimited value: it must be at least `1`. Keep it at or below the sidecar's `MODSEC_REQ_BODY_NOFILES_LIMIT` (128 KiB in the image by default; `CORAZA_REQ_BODY_NOFILES_LIMIT`, 512 KiB, with Coraza), or the sidecar answers 413 itself and the visitor gets that as a block.

#### `modsecBodyReadTimeout`

`string` (Go duration) · default `30s`

Total time ModSec waits to receive a request body that has no `Content-Length` (HTTP/1.1 chunked, or HTTP/2 and HTTP/3 without the header), up to [`modsecBodyLimit`](#modsecbodylimit). Must be more than `0`. A body that has not ended, or gone over the limit, by then is blocked with HTTP 400 and the verdict header `a=error,r=body-read-timeout`, whatever [`bouncerModsecFailureAction`](#bouncermodsecfailureaction) says, and the sidecar is not called. Bodies with a `Content-Length` are not affected. A body that never ends (gRPC client or bidirectional streaming, Connect streaming, an endless upload) is always blocked: exclude those routes with a `bypassModsec` rule, see [Run streaming request bodies through the WAF legs](how-to/streaming-request-bodies.md). With AppSec on the same router, see the note under [`appsecBodyReadTimeout`](#appsecbodyreadtimeout).

#### `modsecUnhealthyBackOffPeriodSecs`

`int64` · default `10`

Cooldown in seconds of the ModSec backoff gate, same rule as `appsecUnhealthyBackOffPeriodSecs`: after 5 sidecar failures in a row, the sidecar is skipped for this long and requests get each router's [`bouncerModsecBackOffAction`](#bouncermodsecbackoffaction) (default `passthrough`), not `bouncerModsecFailureAction`. `0` turns the gate off, so every request calls the sidecar and every failure gets the failure action. Set on the middleware that connects to the sidecar.

### Rate limit

The rate-limit policy and its Redis connection. Every setting below is read only on the middleware with `rateLimitEnabled: true`; routers that apply the policy name it with [`rateLimitInstanceName`](#ratelimitinstancename). See [Limit how often a client calls a route](rate-limit.md).

#### `rateLimitBuckets`

`[]object` · default `[]`

The rate-limit buckets, checked in list order. Required when `rateLimitEnabled` is `true`. Each bucket has a unique `name` (no `:`), optional conditions (`method`, `path`, `host`, `headers`, `cookies`, as in `bouncerActionRules`; none means every request), `key` (list of `from`: `ip`, `header`, `cookie`, `query`, `host`, `path`, `method`, with `name` for `header`/`cookie`/`query`, optional `pattern` with a capture group, and `ipv4Prefix` / `ipv6Prefix` for `ip`; without a `key`, all clients share one counter), `requests` (at least 1), `window` (a duration in whole seconds, at least `1s`), `burst` (only with `rateLimitAlgorithm: tokenBucket`, at least 1, default `requests`), `action` (`ratelimit` by default, or `captcha`; any other value fails at startup), and `final` (default `false`). `algorithm` on a bucket fails at startup: use `rateLimitAlgorithm`. Read only on the middleware with `rateLimitEnabled`. On a router that runs AppSec, client headers named `X-Crowdsec-Appsec-*` are removed before buckets read headers (see [AppSec](#appsec)), so there a bucket keyed on such a header is skipped and a `headers` condition on it sees the header as absent. See [Limit how often a client calls a route](rate-limit.md).

#### `rateLimitAlgorithm`

`string` · default `slidingWindow`

How every bucket of the policy counts: [`slidingWindow`](rate-limit.md#sliding-window) (`requests` per `window`, where the previous window still weighs; a request over the limit still counts) or [`tokenBucket`](rate-limit.md#token-bucket) (refill `requests` per `window`, up to `burst` at once; a request over the limit takes no token). Changing it starts every bucket from zero. Read only on the middleware with `rateLimitEnabled`. See [Choose an algorithm](rate-limit.md#choose-an-algorithm).

#### `rateLimitFailureAction`

`string` · default `passthrough`

What to do when the rate-limit Redis cannot answer: `passthrough`, `ban`, or `captcha` (the captcha of each router that applies the policy; a router without one serves `a=ban,r=captcha-downgrade`). Read only on the middleware with `rateLimitEnabled`. With the sliding window and the default buffered `rateLimitSyncRate`, an unreachable Redis does not trigger it: each replica keeps its own count. It applies with `rateLimitSyncRate: 0`, always with `rateLimitAlgorithm: tokenBucket`, and in every mode to a bucket reached after the 250ms the rate limit may spend on Redis. In the first two, while the backoff gate skips Redis ([`rateLimitUnhealthyBackOffPeriodSecs`](#ratelimitunhealthybackoffperiodsecs)), [`rateLimitBackOffAction`](#ratelimitbackoffaction) applies instead. `ban` or `captcha` with the buffered sliding window loads, and logs WARN `crowdsec ratelimit failure action does not apply to a redis outage` once.

#### `rateLimitBackOffAction`

`string` · default `passthrough`

What to do while the backoff gate skips the rate-limit Redis: `passthrough`, `ban`, or `captcha`, with the same rules as `rateLimitFailureAction`. The verdict header is `a=ban,r=ratelimit-backoff` or `a=captcha,r=ratelimit-backoff`, and the drop counts under `plugin:ratelimit_failure`. Read only on the middleware with `rateLimitEnabled`. Never applies with the buffered sliding window, which has no gate; `ban` or `captcha` there logs the same load WARN as `rateLimitFailureAction`. With a gate, a backoff action laxer than `rateLimitFailureAction` (for example `passthrough` with a failure action `ban`) logs WARN `crowdsec bouncer backoff action laxer than failure action` once at load, and a stricter one WARN `crowdsec bouncer backoff action stricter than failure action`. See [Rate limit › When Redis is down](rate-limit.md#when-redis-is-down).

#### `rateLimitUnhealthyBackOffPeriodSecs`

`int64` · default `10`

Cooldown in seconds of the rate-limit Redis backoff gate, same rule as [`appsecUnhealthyBackOffPeriodSecs`](#appsecunhealthybackoffperiodsecs): after 5 Redis failures in a row (or failures above about 30% of counted buckets), Redis is not called for this long and `rateLimitBackOffAction` applies; then one request probes Redis. `0` turns the gate off, so every counted bucket calls Redis and every failure gets `rateLimitFailureAction`, after waiting up to 250ms. A Redis that rejects the password does not trip the gate: it is a setting to fix, and `rateLimitFailureAction` keeps answering. Only with `rateLimitSyncRate: 0` or `rateLimitAlgorithm: tokenBucket`: the buffered sliding window already stops calling Redis for one sync interval after a failure. Read only on the middleware with `rateLimitEnabled`.

#### `rateLimitStatusCode`

`int` · default `429`

HTTP status of a `ratelimit` answer, from `100` to `599`; use `200` or more, because a 1xx status is not a final answer. Separate from `bouncerRemediationStatusCode`. Read only on the middleware with `rateLimitEnabled`.

#### `rateLimitResponseHeaders`

`bool` · default `true`

Send `Retry-After` on a `ratelimit` answer. Read only on the middleware with `rateLimitEnabled`.

#### `rateLimitQuotaHeaders`

`bool` · default `false`

Send `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Period`, and `X-RateLimit-Reset` on every response to a request that a `ratelimit` or `captcha` bucket counted, allowed or not. A router that observes the rate limit sends none. It does not change `Retry-After`. Read only on the middleware with `rateLimitEnabled`. See [Quota headers](rate-limit.md#quota-headers).

#### `rateLimitSyncRate`

`string` · default `200ms`

How often each replica writes its local sliding-window counts to Redis. `0` writes every hit before answering (exact counts), and is what lets [`rateLimitFailureAction`](#ratelimitfailureaction) and the backoff gate ([`rateLimitUnhealthyBackOffPeriodSecs`](#ratelimitunhealthybackoffperiodsecs)) see a Redis outage. A positive value below `20ms` is treated as `20ms`. Not read with `rateLimitAlgorithm: tokenBucket`, which calls Redis for every counted bucket. Read only on the middleware with `rateLimitEnabled`.

#### `rateLimitStore`

`string` · default `redis`

Where counters are kept. Only `redis` in this version.

#### `rateLimitRedisHost`

`string` · default `redis:6379`

Redis (or Dragonfly) `host:port` that holds the rate-limit counters. It does not fall back to `lapiRedisHost`. The connection is plain TCP; there is no setting for TLS.

#### `rateLimitRedisMaxConnections`

`int64` · default `64`

Most connections open to the rate limit Redis at once, all of them kept for reuse. When they are all busy, the next request waits up to 200 ms for one. Without a free connection, `tokenBucket` and `rateLimitSyncRate: 0` apply `rateLimitFailureAction`, and the default sliding window goes on with the count of that replica. Must be at least `1`. See [Connections and load](connections.md).

#### `rateLimitRedisPassword`

`string` · default `""`

Password for the rate-limit Redis. `rateLimitRedisPasswordFile` reads it from a file.

#### `rateLimitRedisDatabase`

`string` · default `""`

Redis database number for the rate-limit counters.

### Captcha

How the middleware that sets up the captcha (`captchaEnabled: true`) talks to the provider and remembers solved captchas. See [Captcha](captcha.md) and [examples/captcha](../examples/captcha/README.md).

#### `captchaProvider`

`string` · no default

`hcaptcha`, `recaptcha`, `recaptcha-enterprise`, `turnstile`, `eucaptcha`, or `custom`. Required with `captchaEnabled`: without it the middleware does not start and logs `CaptchaProvider: cannot be empty when CaptchaEnabled is true`.

#### `captchaSiteKey`

`string` · no default

Site key from the captcha provider.

#### `captchaSecretKey`

`string` · no default

Secret key from the captcha provider. Required for every provider except `recaptcha-enterprise`.

#### `captchaGateMode`

`string` · default `cookie`

How a solved captcha is remembered. It is one or the other:

- `cookie`: in a signed cookie, so it counts for the browser that solved it. Each Traefik replica checks the cookie on its own: no Redis or other storage is needed, only the same `captchaGateSecret` on every replica. Uses `captchaGateSecret` and `captchaGateBindIp`.
- `ip`: by client IP, in Redis, which is required and must be the same for every replica. No cookie is sent or read. Uses `captchaRedisHost`, `captchaRedisPassword`, and `captchaRedisDatabase`.

Any other value stops the middleware at startup. To choose, see [Cookie or IP](captcha.md#cookie-or-ip).

#### `captchaRedisHost`

`string` · default `redis:6379`

`captchaGateMode: ip` only. Redis (or Dragonfly) `host:port` that holds the solved captchas. It can be the server of the rate limit or of the decision cache, but it does not fall back to them. The connection is plain TCP; there is no setting for TLS.

#### `captchaRedisPassword`

`string` · default `""`

`captchaGateMode: ip` only. Password for that Redis. `captchaRedisPasswordFile` reads it from a file.

#### `captchaRedisDatabase`

`string` · default `""`

`captchaGateMode: ip` only. Redis database number for the solved captchas.

#### `captchaRedisFailureAction`

`string` · default `captcha`

`captchaGateMode: ip` only. What a visitor who is due a captcha gets when that Redis cannot answer (an error, no free connection, or more than 250 ms), so the plugin does not know whether they already solved it:

- `captcha`: the captcha, also right after solving it, until Redis answers.
- `passthrough`: the request continues as if the captcha were solved. During an outage nobody has to solve one.
- `ban`: the ban page, with the verdict header `a=ban,r=captcha-failure`.

It applies to every router that uses this captcha. Bans and the other checks are not affected. See [Failure modes › The captcha Redis](failure-modes.md#the-captcha-redis).

#### `captchaRedisBackOffAction`

`string` · default `captcha`

`captchaGateMode: ip` only. The same choice while the backoff gate skips Redis ([`captchaRedisUnhealthyBackOffPeriodSecs`](#captcharedisunhealthybackoffperiodsecs)). With `ban` the verdict header is `a=ban,r=captcha-backoff`. Set it to the same value as `captchaRedisFailureAction` to get one answer for the whole outage; when they differ, the plugin logs one WARN at load.

#### `captchaRedisUnhealthyBackOffPeriodSecs`

`int64` · default `10`

`captchaGateMode: ip` only. Cooldown in seconds of the captcha Redis backoff gate, same rule as [`appsecUnhealthyBackOffPeriodSecs`](#appsecunhealthybackoffperiodsecs): after 5 failures in a row Redis is not called for this long and `captchaRedisBackOffAction` applies; then one request probes Redis. `0` turns the gate off. A wait for a free connection or a rejected password does not trip it: Redis is up, and `captchaRedisFailureAction` keeps answering.

#### `captchaGateSecret`

`string` · no default

Secret used to sign the cookie that remembers a solved captcha. Required with `captchaGateMode: cookie`; not used with `ip`. Set the same value on every Traefik replica, or visitors have to solve the captcha again. Use a long random value; it is not the provider's secret key.

#### `captchaGateBindIp`

`bool` · default `true`

`captchaGateMode: cookie` only. Tie a solved captcha to the visitor's IP. When `false`, the cookie alone is enough, even if the visitor's IP changes.

#### `captchaGracePeriodSeconds`

`int64` · default `86400` (24 hours)

How long a solved captcha is valid, at least `1`. After that, the visitor is challenged again if something still asks for a captcha: a CrowdSec decision, a rule, AppSec, or the rate limit.

#### `captchaFilePath`

`string` · default `/captcha.html`

Path to the captcha page template. Content-Type is inferred from the extension.

The middleware with `captchaEnabled` loads the template at startup. When the file cannot be read or is not a valid template, the plugin still starts and logs `crowdsec captcha template unavailable` at ERROR with `reason` `unloadable`. An empty value logs the same message at WARN with `reason` `empty`. In both cases the captcha is unavailable: each captcha a router should serve becomes a ban (`a=ban,r=captcha-downgrade`).

A custom template must put this hidden field inside its challenge form:

```html
<input type="hidden" name="crowdsec_captcha_challenge" value="v1">
```

The plugin uses it to recognise a leftover challenge form. Example: the visitor has the captcha open in two tabs, solves it in one, then submits the other. With the field, that second POST is redirected and never reaches your application. Without it, the captcha still works, but the second POST is forwarded to the backend (a route that only accepts GET answers 405). The provider's response field (`g-recaptcha-response`, `h-captcha-response`, ...) is not used for this, because your application's own forms may embed the same widget. When the loaded template does not contain the field, the plugin logs `crowdsec captcha template missing challenge marker` at startup.

When the provider refuses a token or cannot check it, the page is served again with `{{ .Status }}` set to one of the codes below, and the stock page shows the matching message, the code, and a **Try again** button. The same refusal is logged once per 5 seconds per code, as `captcha:ServeHTTP:rejected:<code>`: at WARN for the codes marked *site*, which the site owner has to fix, at INFO otherwise. A provider error is logged as `captcha:ServeHTTP:validate`. After a refusal or an error, a `score` page does not run the check again on its own.

In the table, "siteverify providers" are `hcaptcha`, `recaptcha`, `turnstile`, and `custom`.

| Code | When | Providers |
| --- | --- | --- |
| `LOW_SCORE` | The score is under `captchaEnterpriseMinScore`. | reCAPTCHA Enterprise |
| `ACTION_MISMATCH` (*site*) | The token was issued for another action than `captchaEnterpriseAction`. | reCAPTCHA Enterprise |
| `EXPIRED` | The token is too old, or the provider says it expired or was already used. | reCAPTCHA Enterprise, siteverify providers |
| `DUPE` | The token was already verified. | reCAPTCHA Enterprise, hCaptcha |
| `INVALID_TOKEN` | The token is malformed, missing, or invalid. | reCAPTCHA Enterprise, siteverify providers |
| `BROWSER_ERROR` | Google says the browser failed to run the check. | reCAPTCHA Enterprise |
| `KEY_MISMATCH` (*site*) | The token was issued for another site key, or the site key does not match the secret. | reCAPTCHA Enterprise, hCaptcha |
| `DOMAIN_MISMATCH` (*site*) | The site key does not allow this domain. | reCAPTCHA Enterprise |
| `SECRET_INVALID` (*site*) | The provider does not accept `captchaSecretKey`. | siteverify providers |
| `VERIFIER_CONFIG` (*site*) | The provider refused the plugin's own request: wrong API key or project, missing permission, bad parameters. | all |
| `VERIFIER_UNAVAILABLE` | The provider could not be reached, failed, or answered something unreadable. | all |
| `REJECTED` | Refused with no more specific reason. | all |

The stock page also shows codes found in the browser, with no request to the plugin:

| Code | When |
| --- | --- |
| `SCRIPT_LOAD_FAILED` | The provider's script did not load: blocked by the network or an extension, or refused by the provider. Google refuses it for a `score` page whose site key is a `checkbox` key, so on a `score` page the stock message also suggests a key made for another type of check. |
| `EXECUTE_FAILED` | `score` only. Google would not run the check: the site key does not exist, or it does not allow this domain. |
| `EXECUTE_TIMEOUT` | `score` only. The check did not finish within 15 seconds. |
| `EXPIRED` | The solved checkbox expired before the form was sent. |
| `WIDGET_ERROR` | The checkbox widget reported an error, for example a `score` key used as `checkbox`, or a domain the key does not allow. The provider's own error code, when it gives one, is shown next to it. |

A custom template can show these too: print `{{ .Status }}`, and define `window.crowdsecCaptchaStatus(state, code, detail)` before the provider's script to receive the browser codes (`state` is `busy` or `error`). The plugin's own script calls that function only on a `score` page. On any other page the template calls it, from the `onerror` of the provider's script and from the widget's `data-error-callback` and `data-expired-callback`, as `captcha.html` does. The stock page's messages are in one `messages` object at the top of `captcha.html`; copy it to translate them.

The template variables are:

| Variable | Value |
| --- | --- |
| `{{ .SiteKey }}` | `captchaSiteKey` |
| `{{ .FrontendJS }}` | URL of the provider's script |
| `{{ .FrontendKey }}` | CSS class of the widget; empty for a `score` key |
| `{{ .DrawCheckbox }}` | Not empty when the page must draw a widget |
| `{{ .BootScript }}` | The script that runs a `score` check; empty otherwise, and after a refusal or an error |
| `{{ .Action }}` | `captchaEnterpriseAction`; reCAPTCHA Enterprise only |
| `{{ .Status }}` | The code from the first table; empty on a first visit |
| `{{ .ChallengeURL }}` | `captchaCustomChallengeUrl`; the stock page does not print it |
| `{{ .Domain }}` | The requested host |

#### `captchaSiteverifyHttpTimeout`

`string` (Go duration) · default `10s`

Timeout of one captcha validation call to the provider. Must be more than `0`. These calls go straight to the provider: `HTTP_PROXY` and `HTTPS_PROXY` are ignored, so Traefik needs direct outbound access to it.

#### `captchaCustomJsUrl`

`string` · no default

`custom` only, and required there, like `captchaCustomKey`, `captchaCustomResponse`, and `captchaCustomValidateUrl`. Script URL that loads the widget (hCaptcha: `https://hcaptcha.com/1/api.js`). If it is served from the protected router, visitors who must solve a captcha are allowed to request it.

#### `captchaCustomKey`

`string` · no default

`custom` only. CSS class of the captcha div (hCaptcha: `h-captcha`).

#### `captchaCustomResponse`

`string` · no default

`custom` only. Name of the form field holding the captcha answer (hCaptcha: `h-captcha-response`).

#### `captchaCustomValidateUrl`

`string` · no default

`custom` only. URL that validates the answer (hCaptcha: `https://api.hcaptcha.com/siteverify`).

#### `captchaCustomValidateBody`

`string` · default `""`

`custom` only. How the answer is sent to the validation URL: `form` (or empty) for a form POST, or `json` for a JSON body. Both carry `secret`, `response`, and `remoteip` (the visitor's IP). Any other value fails startup. The answer must be `Content-Type: application/json` with a boolean `success` field.

Example: [Cap Standalone](https://capjs.js.org/) as a `custom` provider:

```yaml
captchaCustomJsUrl: https://<instance>/assets/widget.js
captchaCustomKey: cap
captchaCustomResponse: cap-token
captchaCustomValidateBody: json
captchaCustomValidateUrl: https://<instance>/<site_key>/siteverify
captchaGateSecret: FIXME
captchaProvider: custom
captchaSecretKey: FIXME
captchaSiteKey: FIXME
captchaEnabled: true
```

#### `captchaCustomChallengeUrl`

`string` · default `""`

`custom` only. Challenge URL of the widget (Wicketkeeper: `http://captcha.localhost:8000/v0/challenge`), available in the template as `{{ .ChallengeURL }}`. It must have a path, or the middleware does not start. The stock page does not print it, so a widget that needs it needs its own template. Visitors who must solve a captcha are allowed to request this exact path. See [examples/custom-captcha](../examples/custom-captcha/README.md).

#### `captchaEnterpriseProjectId`

`string` · no default

`recaptcha-enterprise` only. Google Cloud project id. Required.

#### `captchaEnterpriseApiKey`

`string` · no default

`recaptcha-enterprise` only. Google Cloud API key. Required.

#### `captchaEnterpriseKeyType`

`string` · no default

`recaptcha-enterprise` only. `checkbox` or `score`. Required. It must match the type the site key was created with in Google Cloud: a key is either a checkbox key or a score key, and changing this setting without changing `captchaSiteKey` breaks the page (`SCRIPT_LOAD_FAILED` on a `score` page, `WIDGET_ERROR` on a `checkbox` page).

#### `captchaEnterpriseAction`

`string` · default `""`

`recaptcha-enterprise` only. Expected action name. Required for `score` keys, optional for `checkbox` keys.

#### `captchaEnterpriseMinScore`

`string` · default `""`

`recaptcha-enterprise` only. Minimum score to pass, greater than `0` and up to `1` (e.g. `"0.5"`). Required for `score` keys. Optional for `checkbox` keys: when set, it is checked the same way.

#### `captchaEnterpriseScoreDelayMilliseconds`

`int64` · default `1000`

`recaptcha-enterprise` `score` keys only. How long the page waits, once Google's script has loaded, before it runs the check. The page shows a spinner meanwhile. From `0` to `10000`. Google's check itself adds about a second.

### Logging

The plugin writes its logs to stdout, next to Traefik's own. Send them to a file, rotate them, or ship them with Traefik's or the container runtime's log handling (for example the Docker logging driver or journald).

#### `logLevel`

`string` · default `INFO`

`TRACE`, `DEBUG`, `INFO`, `WARN`, or `ERROR`, in any case. Set per middleware. `TRACE` logs every request; `DEBUG` logs startup, refreshes, and errors.

Compiled or on Yaegi v1, Traefik's own log level does not change what the plugin writes. **On Yaegi v2** (`experimental.defaultRuntimeVersion: v2`) the plugin's lines, errors included, appear only when Traefik itself runs with `log.level: DEBUG` (measured with Traefik v3.8.3). At Traefik's `INFO`, an alert on a plugin log line never fires there.

#### `logFormat`

`string` · default `common`

`common` (text) or `json`. Any other value is treated as `common`.

## Read a value from a file

These settings accept either the value itself or, with the `File` variant, a path to a file Traefik can read. When both are set, the file wins. Spaces and line breaks around the value are removed. A file is read when Traefik loads the middleware, not on each request; if a file the middleware needs cannot be read, the middleware does not start.

| Content | File |
| ------- | ---- |
| `lapiKey` | `lapiKeyFile` |
| `lapiTlsCertificateAuthority` | `lapiTlsCertificateAuthorityFile` |
| `lapiTlsClientCertificate` | `lapiTlsClientCertificateFile` |
| `lapiTlsClientKey` | `lapiTlsClientKeyFile` |
| `lapiCapiMachineId` | `lapiCapiMachineIdFile` |
| `lapiCapiPassword` | `lapiCapiPasswordFile` |
| `lapiRedisPassword` | `lapiRedisPasswordFile` |
| `rateLimitRedisPassword` | `rateLimitRedisPasswordFile` |
| `appsecKey` | `appsecKeyFile` |
| `appsecTlsCertificateAuthority` | `appsecTlsCertificateAuthorityFile` |
| `appsecTlsClientCertificate` | `appsecTlsClientCertificateFile` |
| `appsecTlsClientKey` | `appsecTlsClientKeyFile` |
| `captchaSiteKey` | `captchaSiteKeyFile` |
| `captchaSecretKey` | `captchaSecretKeyFile` |
| `captchaEnterpriseApiKey` | `captchaEnterpriseApiKeyFile` |
| `captchaGateSecret` | `captchaGateSecretFile` |
| `captchaRedisPassword` | `captchaRedisPasswordFile` |
