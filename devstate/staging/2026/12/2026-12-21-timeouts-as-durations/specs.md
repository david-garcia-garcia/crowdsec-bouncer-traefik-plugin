# Specs
change: timeouts-as-durations
- modified core_plugin_middleware_config-validation — fold (live spec owns the timeout keys); REMOVED 2, ADDED "HTTP timeouts are per-leg Go durations", "WAF body read timeouts are per leg and positive durations", "Removed timeout keys stop the router"
- modified core_plugin_lapi_connection — fold; RENAMED+MODIFIED "LAPI request-path and background calls have their own timeouts"
- modified core_plugin_lapi_reclaim-key — fold; MODIFIED 2 (both LAPI timeouts on the Open key, parsed)
- modified core_plugin_appsec_client — fold; RENAMED "AppSec transport Timeout is the AppSec duration", MODIFIED 5
- modified core_plugin_modsecurity_client — fold; MODIFIED 1 (identity)
- modified core_plugin_middleware_bouncer — fold; RENAMED "Captcha siteverify Timeout is the captcha duration", MODIFIED 4
- modified build_e2e_pester_crowdsec-stack — fold; MODIFIED 1, ADDED "Real stack proves a removed timeout key stops the router"
- modified core_plugin_appsec_failure-action — fold; MODIFIED 2 (key names)
- modified core_plugin_lapi_admission-gate — fold; MODIFIED 1 (key name)
- modified core_plugin_middleware_captcha-assessments — fold; MODIFIED 1 (key name)
- modified core_plugin_middleware_captcha-eucaptcha-verify — fold; MODIFIED 1 (key name)
- modified core_plugin_modsecurity_inspect — fold; MODIFIED 2 (key names)
- modified core_plugin_wafhop_shared-request — fold; MODIFIED 2 (key names)
