# Specs
change: report-leg-states-in-verdict-header
- fold core_plugin_middleware_bouncer (confidence high; owner of the header values, three requirements added)
- fold core_plugin_lapi_failure-action (confidence high)
- fold core_plugin_ratelimit_client (confidence high)
- fold core_plugin_modsecurity_inspect (confidence high)
- fold core_plugin_middleware_captcha-routing (confidence high)
- fold core_plugin_middleware_captcha-widget (confidence high)
- fold core_plugin_ratelimit_buckets (confidence high)
- fold build_e2e_pester_crowdsec-stack (confidence high; one requirement added)
- archive: all eight verdicts confirmed and synced; change folder is `openspec/changes/archive/2026-12-27-report-leg-states-in-verdict-header`
- archive: `core_plugin_ratelimit_client` backoff requirement also got the "setting off" condition in the live spec; no delta covered it
