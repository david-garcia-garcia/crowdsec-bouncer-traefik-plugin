# Spec

1. [judgement] Header settings outside the startup check — `pkg/configuration/appsec_header_namespace.go:28` — `rateLimitBuckets` `header:` key parts and bucket `headers` predicates also read request headers after the strip, so on a router with AppSec a bucket keyed or filtered on an `X-Crowdsec-Appsec-*` header silently never applies; the config-validation requirement lists only four settings
   Fix: Document in `docs/configuration.md` (`rateLimitBuckets`) that a router with AppSec charges buckets after the strip; do not reject at startup, because buckets are the shared owner policy and may also serve routers without AppSec
   Status: done
   Argument: applied in devdocsimpact as the Fix says: `docs/configuration.md` (`rateLimitBuckets`) states that on a router with AppSec those headers are removed before buckets read headers; no startup reject, because buckets are shared owner policy that can also serve routers without AppSec.
