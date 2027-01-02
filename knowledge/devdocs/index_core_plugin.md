# core / plugin

## DecisionStore
priority: normal
local: core_plugin_decisionstore.md
description: How LAPI Clients share one Store keyed by CrowdSec cursor SessionHex.

## Middleware New
priority: normal
local: core_plugin_middleware.md
description: How Traefik New reclaims a LAPI Client, an AppSec Client, a captcha Client, a ModSec Client, and the rate-limit Client and returns a per-router Bouncer (`core_plugin_middleware_bouncer`).

## Ban page
priority: normal
local: core_plugin_middleware_ban-page.md
description: How handleBanServeHTTP and handleBanStatusServeHTTP write the operator ban response (status, including the relayed AppSec ban http_status and the rate-limit status, Content-Type, Cache-Control, optional template).

## Instance slots
priority: normal
local: core_plugin_middleware_instance-slots.md
description: How named LAPI, AppSec, captcha, ModSec, and rate-limit slots Publish and Subscribe through one published-leg table and Yaegi-safe atomic.Value bindings.

## Local plugin
priority: normal
local: core_plugin_middleware_local-plugin.md
description: How Traefik loads this fork (import equals go.mod; localPlugins from a checkout, pinned catalog release in install examples).

## Config validation
priority: normal
local: core_plugin_middleware_config-validation.md
description: How New rejects invalid Traefik Config (ValidateParams) before opening LAPI.

## Decision scopes
priority: normal
local: core_plugin_decisionscope.md
description: How this plugin matches CrowdSec Range and header-mapped scopes without geolocating.

## AppSec challenge
priority: normal
local: core_plugin_appsec.md
description: How this plugin parses CrowdSec AppSec JSON and relays a bot-detection challenge.

## Trusted-IP lookup
priority: normal
local: core_plugin_ip.md
description: How this plugin stores trusted hop and client CIDRs and answers membership.

## Inbound request
priority: normal
local: core_plugin_clientrequest_inbound-request.md
description: How this plugin holds one inbound request plus GetRemoteIP address, constructor scheme, host name, and origin-form request URI.

## HTTP request rules
priority: normal
local: core_plugin_httprule.md
description: How this plugin compiles method, path, host, header, and cookie request rules once and matches them on *http.Request.

## LAPI usage-metrics
priority: normal
local: core_plugin_lapi_usage-metrics.md
description: How this plugin POSTs CrowdSec usage-metrics with origin and ip_type labels.

## LAPI reclaim key
priority: normal
local: core_plugin_lapi_reclaim-key.md
description: How this plugin keys a reclaimed LAPI Client (ownership key plus SessionHex for the store).

## LAPI scope union
priority: normal
local: core_plugin_lapi_scope-union.md
description: How a stream Client polls opener-only lapiStreamScopes (ip,range plus extras).

## LAPI decision filters
priority: normal
local: core_plugin_lapi_decision-filters.md
description: How a LAPI Client asks only for chosen origins and scenarios (lapiOrigins, lapiScenariosContaining, lapiScenariosNotContaining).

## Stream single-flight
priority: normal
local: core_plugin_lapi_stream-single-flight.md
description: How one DecisionStore skips a stream poll that is already running and publishes health atomically.

## Stream apply
priority: normal
local: core_plugin_lapi_stream-apply.md
description: How this plugin writes one CrowdSec stream payload (deleted before new) into the DecisionStore.

## Remediation fallback
priority: normal
local: core_plugin_lapi_remediation-fallback.md
description: How the LAPI connection stores, deletes, or skips a decision type that is neither ban nor captcha (lapiRemediationFallback).

## OriginBasedDecisionRemap
priority: normal
local: core_plugin_lapi_origin-based-decision-remap.md
description: How each Bouncer remaps origin-keyed LAPI types at request apply, including per-list lists:name matching.

## LAPI connection
priority: normal
local: core_plugin_lapi_connection.md
description: How this plugin stores replaceable LAPI HTTP+auth on the Client (`core_plugin_lapi_connection`).

## LAPI query round trip
priority: normal
local: core_plugin_lapi_query-round-trip.md
description: How one CrowdSec LAPI/CAPI exchange encodes the CAPI login body, renews a token once, releases its body, and names its own failure.

## Captcha gate cookie
priority: normal
local: core_plugin_middleware_captcha-gate.md
description: How captchaGateMode stores captcha grace: in a signed HttpOnly cookie, or by client IP in Redis; never in the connection cache.

## Captcha request routing
priority: normal
local: core_plugin_middleware_captcha-routing.md
description: How handleRemediationServeHTTP routes captcha-kind requests after the captcha gate.

## Captcha siteverify
priority: normal
local: core_plugin_middleware_captcha-siteverify.md
description: How Validate encodes the provider siteverify request and classifies a JSON success reply.

## Assessment
priority: normal
local: core_plugin_middleware_captcha-assessments.md
description: How recaptcha-enterprise posts a solver token to Cloud assessments and classifies valid, action, and score.

## Widget
priority: normal
local: core_plugin_middleware_captcha-widget.md
description: How captcha construction pairs challenge-page widget data with a verifier and how ServeHTTP renders, retries, or omits boot.

## Captcha enterprise config
priority: normal
local: core_plugin_middleware_captcha-enterprise-config.md
description: How ValidateParams accepts recaptcha-enterprise and gates its key-type, project, API key, action, and min-score knobs.

## Eucaptcha verify
priority: normal
local: core_plugin_middleware_captcha-eucaptcha-verify.md
description: How eucaptcha posts a solver token to EU CAPTCHA /v1/verify and classifies success and train.

## Observe mode
priority: normal
local: core_plugin_middleware_observe-only.md
description: How a router runs its checks and action rules, reports the verdict with m=observe, and does not answer.

## Action rules
priority: normal
local: core_plugin_middleware_action-rules.md
description: How bouncerActionRules compile once and fold every matching ban, skip, and captcha token after trusted-IP.

## ModSecurity Client
priority: normal
local: core_plugin_modsecurity_client.md
description: How this plugin reclaims one OWASP CRS sidecar inspect Client.

## ModSecurity inspect
priority: normal
local: core_plugin_modsecurity_inspect.md
description: How this plugin copies an inbound request to the CRS sidecar and classifies allow, copied block, or WAF failure.

## WAF-leg shared request rules
priority: normal
local: core_plugin_wafhop_shared-request.md
description: How AppSec and ModSec share body buffering, the body read deadline, client-gone classification, and the hop-by-hop list through pkg/wafhop while keeping their own limits, timeouts, and fallbacks, and when the bouncer enables full duplex for a body AppSec truncated.

## Rate-limit leg
priority: normal
local: core_plugin_ratelimit.md
description: How the owner opens and publishes the Redis rate-limit Client with its buckets and policy, and how subscribers charge those buckets under their own name between the LAPI and AppSec steps.

