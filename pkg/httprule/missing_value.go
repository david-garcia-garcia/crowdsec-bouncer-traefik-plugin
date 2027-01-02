package httprule

import (
	"log/slog"
	"sort"
)

const (
	// MsgMatchesMissingValue is the WARN for a header or cookie pattern that also matches a request without it.
	MsgMatchesMissingValue = "crowdsec bouncer rule matches a missing value"
	// missingValuePattern is the pattern an operator writes to ask for a missing or empty value.
	missingValuePattern = "^$"
)

// WarnMatchesMissingValue warns once per header or cookie pattern of rule that matches the empty string,
// so it also matches a request without that header or cookie: .* does not mean present, an empty pattern does.
// A negated pattern and ^$ ask for that and do not warn. setting and name locate the row.
func WarnMatchesMissingValue(log *slog.Logger, setting, name string, rule Rule) {
	warnMissingValues(log, setting, name, "headers", rule.Headers)
	warnMissingValues(log, setting, name, "cookies", rule.Cookies)
}

// warnMissingValues warns for one predicate map, in key order. Patterns that do not compile are the constructor's error.
func warnMissingValues(log *slog.Logger, setting, name, predicate string, patterns map[string]string) {
	keys := make([]string, 0, len(patterns))
	for key := range patterns {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		pattern, err := compilePattern(patterns[key])
		if err != nil || pattern.isAny() || pattern.negated || pattern.re.String() == missingValuePattern {
			continue
		}
		if pattern.match("") {
			log.Warn(MsgMatchesMissingValue, "setting", setting, "name", name, "predicate", predicate, "key", key, "pattern", patterns[key])
		}
	}
}
