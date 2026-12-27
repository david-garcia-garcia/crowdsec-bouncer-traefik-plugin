# Scope

1. [judgement] Scope vs Requirements — `requirement.md` — The requested docs list includes "examples only if sibling settings are listed there"; `examples/modsecurity/dynamic.yml:22` and `:48` list the sibling `bouncerRemediationHeadersCustomName`, and the diff does not touch that file. The setting is documented in every named docs page; what is unclear is whether the example should show it
   Fix: Show `bouncerRemediationHeadersLegStates` next to the sibling in `examples/modsecurity/dynamic.yml` (a commented line keeps the opt-in default), or record that the example leaves it out on purpose
   Status: skipped
   Argument: Judgement: the example runs with the setting off, so it stays as it is (tasks.md).
