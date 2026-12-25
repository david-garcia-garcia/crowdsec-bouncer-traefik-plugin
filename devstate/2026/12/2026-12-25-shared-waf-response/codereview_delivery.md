# Delivery

## Motivation
When ModSecurity blocks a request, the visitor gets the block page that the sidecar produced. AppSec does the same job with the page CrowdSec asks to serve. AppSec reads its response whole and then writes it. ModSec copies the page to the visitor while the connection to the sidecar is still open.

So the visitor's reading speed decides how long a sidecar connection is held, and there are 128 of them by default. Measured in Traefik with a 0.86 MB page: 140 clients that stop reading take all the connections, and an unrelated request waits 9.07 s, until `modsecHttpTimeout` frees them. A client that reads slowly gets 561 KB of 864 KB when that timeout expires, and nothing is logged. Pages of a few hundred bytes, such as the stock CRS ones, fit in the network buffers and do not show this.

A second gap: a response from AppSec over 1 MiB with a status other than 200 was never reported to the backoff gate. When that request was the probe that ends a backoff, the gate kept skipping AppSec until the probe expired.

Priority: P2 — it affects deployments whose sidecar serves large pages; small pages do not trigger it

## Implementation
Both legs follow the same steps: read the WAF response whole up to 1 MiB, release the WAF connection, then write to the client. The read and the release are two small functions in `pkg/wafhop` that both legs call. `Inspect` returns the block in memory, so nothing holds the sidecar when the bouncer writes.

The write stays in one function per leg, with the same steps. AppSec also has cookies, a `Content-Type` default and a status clamp, and its remediation header wins over the one in the envelope, while on ModSec the sidecar's wins. One function would need a flag for each.

A ModSec block whose page is over 1 MiB, or does not arrive whole, stays a block: the visitor gets the plugin's ban page. The failure action does not apply, because the sidecar's status is the verdict and the default, `passthrough`, would let the request through. AppSec does apply it to a broken response, because its verdict is in the body.

Same lab with this change: the unrelated request waits 0.00 s and the slow client gets the whole page. The cost is memory: 205 MiB of heap in use with those 140 stalled clients, against 95 MiB.

Expected conflicts, all small: the separate write-deadline change (the write calls in `bouncer_serve_modsec.go` and `bouncer_serve_appsec_verdict.go`), #285 (`pkg/appsec/query.go`, next to the response read) and #286 (`bouncer_serve_modsec.go`). #285 also makes AppSec treat a client that leaves during the response read as gone, as ModSec does here, so this change does not repeat it.

## What this changes
**Operators.** A ModSecurity block page over 1 MiB is replaced by the ban page, with WARN `crowdsec modsec block page unusable`. A page that could not be sent to the client is logged as WARN.
**Admin users.** None.
**Developers.** `modsecurity.Inspect` returns `*modsecurity.Block` instead of `*http.Response`, and `WriteBlock` returns the write error.
**End users.** A slow client gets the whole block page.
