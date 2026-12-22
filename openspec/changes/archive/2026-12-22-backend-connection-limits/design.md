# Design

## Decisions

- **D1. One setting per service, not two.** The cap and the number of kept connections are the same value. Keeping fewer than the cap is what caused the redials, so a second setting would only allow a wrong value.
- **D2. A cap, not only more kept connections.** With 512 or 4,096 kept and no cap, AppSec still failed from 2,000 clients. With 128 and a cap, no request failed at 2,000.
- **D3. Defaults from measurements.** AppSec answers about the same with 32 to 128 connections and less with 256. ModSecurity gains little above 64. Redis is indifferent next to Traefik, and with 5 ms of delay 64 connections reach about 11,000 requests per second against 1,500 with 8. LAPI in `none` mode is limited by LAPI itself with any value. Rejected: no cap by default; a value for "no limit".
- **D4. On the ownership key.** A change opens a new client, like the timeouts. `SessionHex` stays free of it, so a LAPI edit keeps the decision store.

## Non-Goals

- The decision cache in Redis (`lapiRedis*`) keeps its fixed pool of 8 per host: its client belongs to the decision store, which outlives an edit of the setting.
- The captcha provider client.
