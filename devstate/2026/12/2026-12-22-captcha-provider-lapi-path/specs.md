# Specs
change: reject-captcha-without-provider-and-normalise-lapi-path
- fold core_plugin_middleware_config-validation (ADDED: Enabled captcha requires a provider)
- fold core_plugin_middleware_captcha-enterprise-config (MODIFIED: provider allowlist)
- fold core_plugin_lapi_connection (ADDED: The lapiPath trailing slash is optional)
