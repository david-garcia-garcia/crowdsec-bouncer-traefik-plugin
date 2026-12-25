# AppSec and ModSec read the WAF response the same way, and release the WAF connection before writing to the client

Hardening of the two WAF legs. AppSec and ModSec handle the WAF's response through shared code (`pkg/wafhop` is the natural owner; explore decides). Both read the response whole under a cap, release the WAF connection, and only then write to the client.

Today `modsecurity.WriteBlock` copies the block page to the client with the sidecar connection open. Measured with Traefik v3.8.3 and a 1.1 MB block page:

- 140 clients that stop reading take the 128 sidecar connections, and an unrelated request waits 8.3 s, until `modsecHttpTimeout` (10 s) frees them.
- A slow reader gets a silently truncated page when `modsecHttpTimeout` expires: 754 KB of 1152 KB.

Asked:

- Explore whether the write side is shared too: headers minus hop-by-hop, `Cache-Control` default, status, HEAD and no-body statuses, body, error logging. Share what is common; the AppSec JSON envelope and cookies stay in the AppSec leg. Do not force one shape where semantics differ, and say why.
- Decide and document what ModSec does over the cap. Proposal: keep the block and serve the plugin's own ban page; an oversized block never passes.
- Decide what ModSec does when the sidecar fails in the middle of the response body, now that nothing is committed to the client yet (failure action, backoff gate), consistent with AppSec's body read error.
- Keep AppSec's cap and its oversized 200 / non-200 behavior unless explore finds a defect.
- A client that left is not a WAF failure.
- Visitors keep the page and headers they get today for a normal ModSec block, HEAD and redirects included, with a correct `Content-Length`.
- No new public setting unless explore shows it is needed.

Clarified by the requester: the required outcome is symmetry. Shared code is optional, only where it reads naturally as one thing; the rest may stay as two parallel paths of the same shape.

Out of scope: write deadlines and flushes on the plugin's own responses (separate change). The client write stays in one function per path so a caller can wrap it.
