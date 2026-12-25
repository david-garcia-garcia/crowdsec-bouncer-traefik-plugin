## Why

ModSec copies a block page to the client while the connection to the sidecar is open, so a client's reading speed decides how long that connection is held. Measured with a 1.1 MB page: 140 clients that stop reading take all 128 sidecar connections and an unrelated request waits 8.3 s; a client that reads slowly gets 754 KB of 1152 KB when `modsecHttpTimeout` expires, with no log line. AppSec already reads the whole response first. The two legs follow different rules for the same job.

## What Changes

- ModSec reads the block page whole, up to 1 MiB, and releases the sidecar connection before the bouncer writes to the client, as AppSec does. The capped read and the release are two small functions in `pkg/wafhop` that both legs call.
- Each leg keeps its own write path, with the same steps. The page carries its `Content-Length`, and a failed write is logged on both.
- A ModSec block whose page is over 1 MiB, or breaks in the middle, stays a block: the visitor gets the plugin's ban page and the operator a WARN line.
- An AppSec response over the cap is reported to the backoff gate as an answer. What the client gets does not change.
- No new setting.

## Capabilities

### New Capabilities

- `core_plugin_wafhop_shared-response`: how both WAF legs read a WAF response and release its connection.

### Modified Capabilities

- `core_plugin_modsecurity_inspect`: `Inspect` returns the block read whole; a block without a usable page gets the ban page.

## Impact

- Code: `pkg/wafhop`, `pkg/modsecurity`, `pkg/appsec`, `pkg/bouncer`.
- Docs: `docs/modsecurity.md`, `docs/failure-modes.md`; devdocs of both legs and of `wafhop`.
- Operators: block pages over 1 MiB are replaced by the ban page. Stock CRS pages are a few hundred bytes.
- Out of scope: write deadlines on the plugin's own responses.
