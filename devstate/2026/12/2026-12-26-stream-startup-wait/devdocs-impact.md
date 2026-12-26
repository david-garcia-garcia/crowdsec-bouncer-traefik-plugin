# Devdocs impact
change: wait-for-first-stream-sync

## Units
- LAPI startup wait — subsystem — `pkg/lapi/startup_wait.go`
- LAPI poll timer — pattern — `pkg/lapi/poll_timer.go`
- LAPI reclaim key — pattern — `core_plugin_lapi_reclaim-key`

## Findings
- [x] missing-usage  LAPI startup wait — `core_plugin_lapi_connection` did not say where a constructor may wait, how the wait ends, or the retry delay while it is open
- [x] stale-usage  LAPI reclaim key — `core_plugin_lapi_reclaim-key` did not say that the setting is on neither key
