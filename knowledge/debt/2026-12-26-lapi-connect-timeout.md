# LAPI connections have no connect timeout of their own

IssueKey: 2026-12-26-stream-startup-wait
Size: large
Action: note

## Why this follow-up
A LAPI address that drops packets holds one stream poll for the whole `lapiStreamTimeout` (60 s by default). With `lapiStreamStartupWaitSeconds`, that one attempt can use up the wait, so a LAPI that comes up meanwhile is found late or not at all.

## Why it was not taken
The transport is shared by every LAPI call, so a connect timeout changes `live` and `none` lookups, metrics and CAPI too.

## Risks
Too short a value fails connections over slow links that work today.

## Context
`pkg/lapi/client_http.go` `newTransport` sets no `DialContext`. `pkg/modsecurity/client_http.go` sets one, with the closure Yaegi needs.
