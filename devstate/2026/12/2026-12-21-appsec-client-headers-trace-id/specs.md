# Specs
change: drop-appsec-client-headers-and-forward-trace-id
- modified core_plugin_appsec_client — FindSpecHost fold, confidence medium (candidates: core_plugin_appsec_client, core_plugin_wafhop_shared-request, core_plugin_appsec_bot-detection); ADDED "Query forwards no client AppSec control header", "Query sends the policy transaction id"; MODIFIED "Forward path strips hop-by-hop headers", "Query forwards client HTTP version"
- modified core_plugin_middleware_bouncer — FindSpecHost fold, confidence high (candidates: core_plugin_middleware_bouncer, core_plugin_appsec_client); ADDED "A router with AppSec drops client AppSec control headers from every request", "Ban page and AppSec share one trace id"
- modified core_plugin_middleware_config-validation — FindSpecHost fold, confidence high (candidates: core_plugin_middleware_config-validation); ADDED "Request-header settings stay outside the AppSec namespace on a router with AppSec"
