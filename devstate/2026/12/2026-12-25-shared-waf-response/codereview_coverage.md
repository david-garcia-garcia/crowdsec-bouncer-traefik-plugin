# Test coverage

1. [hard] Slow reader unproven by a unit test — `openspec/changes/read-waf-response-before-relay/specs/core_plugin_wafhop_shared-response/spec.md` — only the Traefik lab proves that a page read slower than `modsecHttpTimeout` arrives whole
   Fix: Test that a page is written whole after `modsecHttpTimeout` has passed
   Status: done
   Argument: `TestInspect_pageOutlivesModsecHTTPTimeout`
