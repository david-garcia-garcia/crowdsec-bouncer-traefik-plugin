# AppSec transaction id header (CrowdSec v1.8.3)

How CrowdSec AppSec takes `X-Crowdsec-Appsec-Transaction-Id` from the remediation component, where that value shows up, and which `X-Crowdsec-Appsec-*` headers CrowdSec reads. Source pins: `github.com/crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7` (tag `v1.8.3`), `github.com/crowdsecurity/crowdsec@3d369d64eb3e9ba770ed39aedc83ffd3170aef4c` (tag `v1.8.2`), and the Coraza fork v1.8.3 pins in `go.mod` (`github.com/crowdsecurity/coraza/v3 v3.8.1-crowdsec.20261110`). Fetched 2026-12-21.

## The header becomes the request id, unchecked

`NewParsedRequestFromRequest` reads `X-Crowdsec-Appsec-Transaction-Id` with `r.Header.Get`. An empty value gets `uuid.New().String()`. Any other value is used as is: no pattern, no length limit, no trimming. The value becomes `ParsedRequest.UUID`. Owner: `github.com/crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7:pkg/appsec/request.go` (lines 31-32, 591-594, 649). Extract: `.sources/request.go-v1.8.3.md`.

`v1.8.2` has the same code (lines 427-429). Owner: `github.com/crowdsecurity/crowdsec@3d369d64eb3e9ba770ed39aedc83ffd3170aef4c:pkg/appsec/request.go`.

## Where the value appears

- Coraza transaction id: the runner opens each band with `appsec.NewExtendedTransaction(engine, request.UUID)`, which calls `engine.NewTransactionWithID(uuid)`. Owner: `...@8a7a1774:pkg/acquisition/modules/appsec/appsec_runner.go` (lines 302, 338) and `...@8a7a1774:pkg/appsec/tx.go` (lines 18-23). Extract: `.sources/appsec_runner.go-v1.8.3.md`.
- Coraza `UNIQUE_ID`: the Coraza fork sets `tx.variables.uniqueID.Set(tx.id)`, so SecLang rules see the header value as `UNIQUE_ID`. Owner: `github.com/crowdsecurity/coraza/v3@v3.8.1-crowdsec.20261110:internal/corazawaf/waf.go` (line 285). Extract: `.sources/coraza-waf.go-v3.8.1-crowdsec.md`.
- Logs: the listener and runner loggers carry `request_uuid=<value>` and Coraza debug lines carry `tx_id=<value>`. At info level few lines carry it (the allowlist line); most are debug (`Request received in runner`, `Response: ...`). Owner: `...@8a7a1774:pkg/acquisition/modules/appsec/config.go` (line 451) and `appsec_runner.go` (lines 493-495, 579).
- Events: WAF events carry it as `evt.Parsed.req_uuid`; challenge and `RateLimit()` alerts put `request_uuid` in their meta. The WAF alert meta built by `AppsecEventGeneration` (`rule_name`, `message`, `uri`, `matched_zones`, `data`, `target_fqdn`) does not include it. Owner: `...@8a7a1774:pkg/appsec/event.go` (lines 42-53), `pkg/appsec/challenge_alert.go` (line 45), `pkg/appsec/ratelimit.go` (line 304), `pkg/acquisition/modules/appsec/utils.go` (lines 63-141).

## Headers CrowdSec reads and strips

`forwardedHeaders` lists the eight headers a bouncer supplies: `X-Crowdsec-Appsec-Ip`, `-Host`, `-Uri`, `-Verb`, `-User-Agent`, `-Api-Key`, `-Http-Version`, `-Transaction-Id`. CrowdSec deletes exactly these from the request before Coraza sees it. Any other `X-Crowdsec-Appsec-*` name stays on the request and is inspected as a client header. Owner: `...@8a7a1774:pkg/appsec/request.go` (lines 349-361, 597-599).

## CRS sampling reads UNIQUE_ID

CRS 4 rule 901410 derives `TX.sampling_rnd100` from `sha1(UNIQUE_ID)`; rule 901450 removes every `OWASP_CRS` rule when that number is not below `tx.sampling_percentage`. Rule 901400 skips the sampling block when the percentage is 100 (the CRS default). So, only when an operator lowers sampling, whoever chooses the transaction id chooses whether CRS inspects the request. Owner: `github.com/corazawaf/coraza-coreruleset@v0.0.0-20240226094324-415b1017abdc:rules/@owasp_crs/REQUEST-901-INITIALIZATION.conf` (rules 901400-901450). That CrowdSec hub CRS collections ship the same rule is `authority: inference` (it is a stock CRS 4 rule; the hub files were not read). Extract: `.sources/REQUEST-901-INITIALIZATION.conf.md`.

## Measured

A throwaway local probe against the e2e image `crowdsecurity/crowdsec:v1.8.3` (`LEVEL_DEBUG=true`, listener 7422) sent `X-Crowdsec-Appsec-Transaction-Id` directly. The container log showed `request_uuid=<value>` and `tx_id=<value>` for a plain value, for a CRS-blocked request, for a 300-character value (kept whole), and for `odd value <x> "q"` (kept, quoted by logrus). 2026-12-21.
