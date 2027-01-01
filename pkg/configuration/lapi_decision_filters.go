package configuration

import (
	"fmt"
	"sort"
	"strings"
)

const (
	// lapiBlocklistOriginPrefix starts the lists:<name> spelling, which LAPI does not know as an origin.
	lapiBlocklistOriginPrefix = "lists:"
	// lapiProfileOriginPrefix starts the origin CrowdSec stores when a profile sets its own.
	lapiProfileOriginPrefix = "crowdsec/"
)

// knownLapiOrigins are the origins CrowdSec ships, in the case LAPI matches.
//
//nolint:gochecknoglobals // read-only list
var knownLapiOrigins = []string{"cscli", "crowdsec", "console", "cscli-import", "lists", "CAPI", "remediation_sync"}

// LapiDecisionFilters are the canonical decision filters of one LAPI connection. An empty list is no filter.
type LapiDecisionFilters struct {
	Origins                []string
	ScenariosContaining    []string
	ScenariosNotContaining []string
}

// NewLapiDecisionFilters normalizes lapiOrigins, lapiScenariosContaining and lapiScenariosNotContaining.
// It does not modify config.
func NewLapiDecisionFilters(config *Config) LapiDecisionFilters {
	return LapiDecisionFilters{
		Origins:                canonicalFilterWords(config.LapiOrigins, canonicalLapiOrigin),
		ScenariosContaining:    canonicalFilterWords(config.LapiScenariosContaining, strings.ToLower),
		ScenariosNotContaining: canonicalFilterWords(config.LapiScenariosNotContaining, strings.ToLower),
	}
}

// Empty reports whether no filter has a word.
func (f LapiDecisionFilters) Empty() bool {
	return len(f.Origins) == 0 && len(f.ScenariosContaining) == 0 && len(f.ScenariosNotContaining) == 0
}

// UnknownOrigins are the origins CrowdSec neither ships nor builds from a profile (crowdsec/<name>).
func (f LapiDecisionFilters) UnknownOrigins() []string {
	unknown := make([]string, 0, len(f.Origins))
	for _, origin := range f.Origins {
		if isKnownLapiOrigin(origin) {
			continue
		}
		unknown = append(unknown, origin)
	}
	return unknown
}

// canonicalFilterWords splits entries on commas, trims, drops blanks, applies spell to each word,
// de-duplicates and sorts. It is nil when no word is left.
func canonicalFilterWords(entries []string, spell func(string) string) []string {
	var words []string
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		for _, raw := range strings.Split(entry, ",") {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			word := spell(trimmed)
			if _, exists := seen[word]; exists {
				continue
			}
			seen[word] = struct{}{}
			words = append(words, word)
		}
	}
	sort.Strings(words)
	return words
}

// canonicalLapiOrigin is the CrowdSec spelling of a known origin in any case, or origin as written.
func canonicalLapiOrigin(origin string) string {
	for _, known := range knownLapiOrigins {
		if strings.EqualFold(origin, known) {
			return known
		}
	}
	return origin
}

// isKnownLapiOrigin reports whether origin is one CrowdSec ships or a non-empty crowdsec/<name>.
func isKnownLapiOrigin(origin string) bool {
	if strings.HasPrefix(origin, lapiProfileOriginPrefix) {
		return len(origin) > len(lapiProfileOriginPrefix)
	}
	return contains(knownLapiOrigins, origin)
}

// validateLapiOrigins rejects lists:<name> in lapiOrigins: LAPI would match no decision with it.
func validateLapiOrigins(config *Config) error {
	for _, origin := range NewLapiDecisionFilters(config).Origins {
		if strings.HasPrefix(strings.ToLower(origin), lapiBlocklistOriginPrefix) {
			return fmt.Errorf("LapiOrigins: %q is not a LAPI origin: set lapiOrigins to \"lists\" for every blocklist, "+
				"and lapiScenariosContaining to the name of one to take only that one; "+
				"the lists:<name> spelling belongs to bouncerOriginBasedDecisionRemap", origin)
		}
	}
	return nil
}
