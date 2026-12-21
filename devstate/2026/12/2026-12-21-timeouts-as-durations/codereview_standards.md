# Standards

1. [judgement] Test-only constant in production — `pkg/configuration/configuration.go` — `DefaultBodyReadTimeout` (a `time.Duration`) is read only by `appsec.NewTestClient`; `New()` uses `DefaultBodyReadTimeoutString`
   Fix: Keep one default per form, or derive the test client's value from the string default
   Status: skipped
   Argument: design D1 names `DefaultBodyReadTimeout = 30 * time.Second`; `NewTestClient` is an exported helper other packages' tests use, and it replaces `DefaultBodyReadTimeoutSeconds`, which had the same reader.
