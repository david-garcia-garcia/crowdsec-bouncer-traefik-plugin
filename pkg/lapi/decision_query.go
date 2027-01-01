package lapi

import (
	"net/url"
	"strings"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
)

// encodeQueryWords is one LAPI list value: each word URL-encoded, joined with a literal comma.
// LAPI splits the decoded value on commas and reads only the first value of a repeated parameter.
func encodeQueryWords(words []string) string {
	encoded := make([]string, 0, len(words))
	for _, word := range words {
		encoded = append(encoded, url.QueryEscape(word))
	}
	return strings.Join(encoded, ",")
}

// encodeDecisionFilters is the query suffix for the set filters, each parameter with a leading &.
// An empty list adds nothing: LAPI reads an empty parameter as a filter, not as no filter.
func encodeDecisionFilters(filters configuration.LapiDecisionFilters) string {
	return encodeDecisionFilter("origins", filters.Origins) +
		encodeDecisionFilter("scenarios_containing", filters.ScenariosContaining) +
		encodeDecisionFilter("scenarios_not_containing", filters.ScenariosNotContaining)
}

// encodeDecisionFilter is &name=words, or empty when there are no words.
func encodeDecisionFilter(name string, words []string) string {
	if len(words) == 0 {
		return ""
	}
	return "&" + name + "=" + encodeQueryWords(words)
}
