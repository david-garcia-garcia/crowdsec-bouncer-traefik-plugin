# Specs
change: forward-whole-body-after-truncated-appsec-read
- modified core_plugin_wafhop_shared-request (FindSpecHost: fold, high; requirement "ReadBody buffers under the leg's limit and restores the body" gains the full-duplex forward and three scenarios; candidates: core_plugin_wafhop_shared-request, core_plugin_appsec_client, core_plugin_middleware_bouncer)
- modified core_plugin_appsec_client (FindSpecHost: fold, high; requirement "Non-positive body limit is the default cap" states the whole forward also to an origin that answers while it reads; candidates: core_plugin_appsec_client, core_plugin_wafhop_shared-request)
