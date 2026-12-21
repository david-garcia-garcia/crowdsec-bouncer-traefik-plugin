# Nitpicks

1. [judgement] Symmetry — `pkg/configuration/configuration.go` — the body read default is `DefaultBodyReadTimeoutString` while the other string defaults carry no suffix (`DefaultAppsecHTTPTimeout`, `DefaultLapiStreamTimeout`)
   Fix: Rename to a suffix-free name if the `time.Duration` twin goes away
   Status: skipped
   Argument: the unsuffixed name is taken by the parsed `time.Duration` default named in design D1; one shared body read default serves both WAF legs.
