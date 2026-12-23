# Spec

1. [judgement] Blocklist error stops at `lists` — `pkg/configuration/lapi_decision_filters.go:102` — the SHALL is met, but `explore.md` planned a message that also names `lapiScenariosContaining: [<name>]`; an operator who follows the message alone selects every blocklist instead of one
   Fix: Add the `lapiScenariosContaining` hint to the error text
   Status: skipped
   Argument: judgement; the change spec does not ask for it and `docs/configuration.md` explains how to select one blocklist, with the limit that the word applies to every selected origin.
