# Issues

- [ ] note large  `knowledge/debt/2026-12-26-lapi-connect-timeout.md`
  Why: a LAPI address that drops packets holds one poll for up to `lapiStreamTimeout`, which can use up the startup wait.
