# Spec

1. [judgement] Connection table omits the read-timeout keys — `docs/how-it-works.md:67` — the "What lives where" table lists each leg's connection-level settings but not `appsecBodyReadTimeoutSeconds` / `modsecBodyReadTimeoutSeconds`, which the live specs put in each leg's reclaim identity (`core_plugin_appsec_client` "AppSec is reclaimed by listener identity", `core_plugin_modsecurity_client` "ModSecurity is reclaimed by sidecar identity"), so an operator may set them on a router that only uses the connection and see no effect
   Fix: Add `appsecBodyReadTimeoutSeconds` to the AppSec row and `modsecBodyReadTimeoutSeconds` to the ModSec row of the "On the middleware that connects" column
   Status: done
   Argument: Added both keys to their rows in `docs/how-it-works.md`; `go test ./tests/docs` green.
2. [judgement] Streaming how-to implies one WARN per blocked request — `docs/how-to/streaming-request-bodies.md:5` — "Traefik logs a WARN line that names the request" reads as one line per request, while `core_plugin_middleware_bouncer` "Body read deadline is logged at WARN once per window per leg" debounces it (5 s per leg, `pkg/bouncer/bouncer_serve_waf.go`)
   Fix: Say the WARN is logged at most once every 5 seconds per WAF
   Status: done
   Argument: The sentence now ends "(at most one line every 5 seconds per WAF)".
