# Standards

1. [hard] Wrong measurement in a usage doc — `knowledge/devdocs/core_plugin_ip.md:61` — says the yaegi trie build costs "about 10x the compiled build"; the measured figures are 16.8 ms under yaegi vs 0.23 ms compiled (about 73x), and 10.7x is the ratio to upstream's yaegi slice
   Fix: State both ratios with their figures (about 73x the compiled build, about 10.7x upstream's slice under yaegi)
   Status: done
   Argument: `core_plugin_ip.md` now gives 16.8 ms vs 0.23 ms compiled (about 73x) and about 10.7x upstream's slice under yaegi.
2. [judgement] Validate with a product — `pkg/configuration/configuration.go:585` — `ValidateParams` now returns runtime objects (`TrustedIPCheckers`), so the validation gate also builds request-path state
   Fix: Keep validation pure and build the pools in a separate constructor step called from `plugin.go`
   Status: skipped
   Argument: judgement; the owner decision names "ValidateParams returns/keeps the checkers", and the root package passes them on unchanged.
