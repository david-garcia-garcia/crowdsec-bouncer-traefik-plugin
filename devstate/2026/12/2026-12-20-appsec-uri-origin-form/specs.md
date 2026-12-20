# Specs
change: send-appsec-uri-in-origin-form
- fold core_plugin_appsec_client — high; REMOVED "AppSec URI is the inbound-request absolute URL", ADDED "AppSec URI is the inbound-request origin-form URI"; candidates: core_plugin_appsec_client, core_plugin_clientrequest_inbound-request
- fold core_plugin_clientrequest_inbound-request — high; REMOVED "Absolute client-facing URL uses constructor scheme", ADDED "Origin-form request URI is a constructor snapshot"; live Purpose edited in this change; candidates: core_plugin_clientrequest_inbound-request, core_plugin_appsec_client
- fold core_plugin_appsec_bot-detection — high; MODIFIED "Challenge is relayed to the client" (Secure on relayed user_cookies under https); candidates: core_plugin_appsec_bot-detection, core_plugin_middleware_captcha-gate
- fold build_e2e_pester_crowdsec-stack — high; MODIFIED "CI runs Pester and mock as separate jobs" and "Real stack covers AppSec bot-detection challenge" (CrowdSec v1.8.3, granted cookie follows the client scheme); candidates: build_e2e_pester_crowdsec-stack
