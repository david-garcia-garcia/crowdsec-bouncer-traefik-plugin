# Delivery

## Motivation
Upstream asked for a millisecond AppSec timeout ([maxlerebourg/crowdsec-bouncer-traefik-plugin#419](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pull/419), from issue [maxlerebourg/crowdsec-bouncer-traefik-plugin#388](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/388)): with one shared timeout in whole seconds, a hanging AppSec held every request for at least a second. This fork already had one timeout per leg (`appsecHttpTimeoutSeconds`, `lapiHttpTimeoutSeconds`, `modsecHttpTimeoutSeconds`, `captchaSiteverifyHttpTimeoutSeconds`, plus the two WAF body read timeouts), so upstream's core complaint was solved here; what remained was the rest of it.

Every timeout was an integer number of seconds with a minimum of 1, so no leg could be cut below one second. The request-path defaults were 10 seconds: with AppSec or LAPI hanging and default settings, each request on a `live`/`none` router or an AppSec router waited 10 seconds before its failure action applied.

LAPI used one `http.Client` for everything: live and none lookups on the request path, stream pulls (the first one after startup included), CAPI login and downloads in `alone`, and the usage-metrics push. A value short enough for a live lookup would also cut a large stream or CAPI download, so operators could not lower the lookup timeout without breaking background sync.

Upstream #419 answers with a millisecond integer key for AppSec only. This change differs: every timeout becomes a Go duration (sub-second values on every leg), the AppSec and LAPI request-path defaults drop to `2s`, and LAPI request-path lookups and background calls get separate timeouts.

Priority: P2 — operators had real latency pain on dependency hangs, with a workaround (raise or keep whole-second values) and no data loss.

## Implementation
`Config` holds the seven timeouts as strings (`appsecHttpTimeout`, `modsecHttpTimeout`, `lapiHttpTimeout`, `lapiStreamTimeout`, `captchaSiteverifyHttpTimeout`, `appsecBodyReadTimeout`, `modsecBodyReadTimeout`); the Go field names spell the keys Traefik matches, and the fields stay strings because Traefik's plugin decoder has no string-to-duration hook. One parser (trim, `time.ParseDuration`, more than 0) backs both `ValidateParams`, which fails startup with an error starting with the field name, and the per-key accessors the legs call. The `*Seconds` keys are removed with no alias and no detection: Traefik drops unknown plugin keys silently (measured on v3.7.19), by owner decision.

LAPI builds one `*http.Transport` (one pool, one TLS config) and two clients over it: live and none lookups go through the request-path client (`lapiHttpTimeout`), stream pulls, CAPI login and downloads, and the metrics push through the background client (`lapiStreamTimeout`). `sendQuery` takes the call path, and the alone-mode 401 replay keeps it. Every leg's shared-instance identity stores parsed durations, so `2s` and `2000ms` share an instance; both LAPI timeouts are on the LAPI Open key, and `fieldsDiffer` plus the `lapi transport replaced` log carry both. The body read WARN names the new keys and logs `timeout` as a duration string.

## What this changes
**Operators.** Breaking: every `*Seconds` timeout key is removed; rewrite each with a unit before upgrading (`lapiHttpTimeoutSeconds: 10` becomes `lapiHttpTimeout: 10s`; Docker labels and Kubernetes CRDs take the same strings). Traefik silently ignores the old keys, so an unmigrated config runs on the new defaults without any log line, and with defaults a hanging AppSec or LAPI lookup now applies the failure action after 2s instead of 10s.

| Removed key | New key | Default |
| --- | --- | --- |
| `appsecHttpTimeoutSeconds` | `appsecHttpTimeout` | `2s` |
| `modsecHttpTimeoutSeconds` | `modsecHttpTimeout` | `10s` |
| `lapiHttpTimeoutSeconds` | `lapiHttpTimeout` (live and none lookups) | `2s` |
| (new) | `lapiStreamTimeout` (stream pulls incl. startup, CAPI login and downloads, metrics push) | `60s` |
| `captchaSiteverifyHttpTimeoutSeconds` | `captchaSiteverifyHttpTimeout` | `10s` |
| `appsecBodyReadTimeoutSeconds` | `appsecBodyReadTimeout` | `30s` |
| `modsecBodyReadTimeoutSeconds` | `modsecBodyReadTimeout` | `30s` |

A value without a unit, `0`, or a negative value stops the middleware at startup with an error naming the key.

**Admin users.** None.

**Developers.** Timeout fields on `configuration.Config` are Go duration strings read through `configuration.<Key>Duration(cfg)`; `appsec.Client.BodyReadTimeout()` and `modsecurity.Client.BodyReadTimeout()` return a `time.Duration`.

**End users.** With default settings, a request whose AppSec or LAPI lookup hangs gets its failure action after about 2 seconds instead of 10.
