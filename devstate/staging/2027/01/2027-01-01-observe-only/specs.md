# Specs
change: observe-only-mode
- added core_plugin_middleware_observe-only
- modified core_plugin_middleware_bouncer
- modified core_plugin_middleware_captcha-routing
- modified core_plugin_middleware_config-validation
- modified core_plugin_modsecurity_inspect
- modified core_plugin_lapi_failure-action
- modified core_plugin_lapi_usage-metrics
- modified core_plugin_ratelimit_buckets
- modified core_plugin_ratelimit_client
- modified build_e2e_pester_crowdsec-stack
- modified core_plugin_middleware_captcha-widget

## FindSpecHost

- `core_plugin_middleware_observe-only`: new. The mode crosses every leg and the action rules; no live spec owns it, and the family `core_plugin_middleware` exists. It states that it overrides the writers of the other specs on a step that observes.
- The other nine: fold. Each already owns the header value, the bucket action, or the e2e case that changes.

Archive: the verdicts above were checked against the catalog and hold. `core_plugin_middleware_captcha-widget` only takes the renamed function `WriteFormRedirect`.
