// Package httprule compiles HTTP request exemption rules (method, path, host, headers, cookies).
package httprule

import (
	"errors"
	"fmt"
	"net/http"
	"net/textproto"
	"regexp"
	"strings"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
)

const matchEverythingPattern = ".*"

// Set is a compiled list of rules. Match is OR; the first matching rule wins.
type Set struct {
	hasCookiePredicate bool
	rules              []compiledRule
}

// compiledRule is one compiled exemption.
type compiledRule struct {
	cookies []valuePredicate
	headers []valuePredicate
	host    textPattern
	method  textPattern
	path    textPattern
}

// textPattern is one compiled authoring pattern. A nil re means any. negated inverts the result of re.
type textPattern struct {
	negated bool
	re      *regexp.Regexp
}

// valuePredicate is a header or cookie check. A pattern with a nil re means the name is present.
type valuePredicate struct {
	name    string
	pattern textPattern
}

// New compiles rules once. An empty list matches nothing. Fully empty rules and invalid RE2 fail.
func New(rules []Rule) (*Set, error) {
	return compileSet(rules, false)
}

// NewWithCatchAll compiles rules like New, except that a rule whose every predicate is any
// matches every request instead of failing. Invalid RE2 still fails.
func NewWithCatchAll(rules []Rule) (*Set, error) {
	return compileSet(rules, true)
}

// compileSet compiles every rule in list order. allowCatchAll keeps a rule with no predicate.
func compileSet(rules []Rule, allowCatchAll bool) (*Set, error) {
	set := &Set{rules: make([]compiledRule, 0, len(rules))}
	for i, rule := range rules {
		compiled, err := compileRule(rule, allowCatchAll)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i, err)
		}
		if len(compiled.cookies) > 0 {
			set.hasCookiePredicate = true
		}
		set.rules = append(set.rules, compiled)
	}
	return set, nil
}

// Match reports whether any compiled rule matches req. First match wins.
// Cookie is parsed once only when this set has a cookie predicate.
func (set *Set) Match(req clientrequest.Request) bool {
	if set == nil || req.Request == nil {
		return false
	}
	// Parse Cookie once when hasCookiePredicate.
	var cookies []*http.Cookie
	if set.hasCookiePredicate {
		cookies = req.Cookies()
	}
	// First matching rule wins.
	for i := range set.rules {
		if set.rules[i].match(req, cookies) {
			return true
		}
	}
	return false
}

// Matching returns every matching index in list order. Cookie is parsed once when this set has a cookie predicate.
func (set *Set) Matching(req clientrequest.Request) []int {
	if set == nil || req.Request == nil {
		return nil
	}
	var cookies []*http.Cookie
	if set.hasCookiePredicate {
		cookies = req.Cookies()
	}
	var hits []int
	for i := range set.rules {
		if set.rules[i].match(req, cookies) {
			hits = append(hits, i)
		}
	}
	return hits
}

// hasPath reports whether the rule at index i has a path predicate.
func (set *Set) hasPath(i int) bool {
	return set != nil && i >= 0 && i < len(set.rules) && !set.rules[i].path.isAny()
}

// compileRule rejects invalid syntax, and a rule whose every predicate is any unless allowCatchAll is set.
func compileRule(rule Rule, allowCatchAll bool) (compiledRule, error) {
	method, err := compileMethod(rule.Method)
	if err != nil {
		return compiledRule{}, fmt.Errorf("method: %w", err)
	}
	path, err := compilePattern(rule.Path)
	if err != nil {
		return compiledRule{}, fmt.Errorf("path: %w", err)
	}
	host, err := compilePattern(rule.Host)
	if err != nil {
		return compiledRule{}, fmt.Errorf("host: %w", err)
	}
	headers, err := compileValuePredicates(rule.Headers, true)
	if err != nil {
		return compiledRule{}, fmt.Errorf("headers: %w", err)
	}
	cookies, err := compileValuePredicates(rule.Cookies, false)
	if err != nil {
		return compiledRule{}, fmt.Errorf("cookies: %w", err)
	}
	if !allowCatchAll && method.isAny() && path.isAny() && host.isAny() && len(headers) == 0 && len(cookies) == 0 {
		return compiledRule{}, errors.New("empty")
	}
	return compiledRule{cookies: cookies, headers: headers, host: host, method: method, path: path}, nil
}

// compileMethod is compilePattern, except that .* without ! is any too.
func compileMethod(raw string) (textPattern, error) {
	if strings.TrimSpace(raw) == matchEverythingPattern {
		return textPattern{}, nil
	}
	return compilePattern(raw)
}

// compilePattern trims, strips one leading !, and compiles Go RE2. Empty after trim is any.
func compilePattern(raw string) (textPattern, error) {
	pattern := strings.TrimSpace(raw)
	if pattern == "" {
		return textPattern{}, nil
	}
	negated := strings.HasPrefix(pattern, "!")
	if negated {
		pattern = strings.TrimSpace(strings.TrimPrefix(pattern, "!"))
		if pattern == "" {
			return textPattern{}, errors.New("empty negation")
		}
		if strings.HasPrefix(pattern, "!") {
			return textPattern{}, errors.New("double negation")
		}
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return textPattern{}, err
	}
	return textPattern{negated: negated, re: compiled}, nil
}

// compileValuePredicates compiles a name→pattern map. canonicalize uses CanonicalMIMEHeaderKey.
func compileValuePredicates(raw map[string]string, canonicalize bool) ([]valuePredicate, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	predicates := make([]valuePredicate, 0, len(raw))
	for name, pattern := range raw {
		compiledName := strings.TrimSpace(name)
		if canonicalize {
			compiledName = textproto.CanonicalMIMEHeaderKey(compiledName)
		}
		compiledPattern, err := compilePattern(pattern)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", compiledName, err)
		}
		predicates = append(predicates, valuePredicate{name: compiledName, pattern: compiledPattern})
	}
	return predicates, nil
}

// match is AND of method, path, host, headers, then cookies. Host reads req.Hostname().
func (rule compiledRule) match(req clientrequest.Request, cookies []*http.Cookie) bool {
	if !rule.method.match(req.Method) {
		return false
	}
	path := ""
	if req.URL != nil {
		path = req.URL.Path
	}
	if !rule.path.match(path) {
		return false
	}
	if !rule.host.isAny() && !rule.host.match(req.Hostname()) {
		return false
	}
	if !matchValuePredicates(rule.headers, req.Header) {
		return false
	}
	return matchCookies(rule.cookies, cookies)
}

// isAny reports whether the pattern was omitted.
func (pattern textPattern) isAny() bool {
	return pattern.re == nil
}

// match applies the unanchored RE2 to one value. Any always matches. negated inverts.
func (pattern textPattern) match(value string) bool {
	return pattern.isAny() || pattern.re.MatchString(value) != pattern.negated
}

// matchValues reports whether the values of one header or cookie name satisfy the predicate.
// Without a pattern the name must be present. With one, a missing name reads as one empty value and
// one RE2 hit is enough; negated inverts that, so no value may hit.
func (predicate valuePredicate) matchValues(values []string) bool {
	if predicate.pattern.isAny() {
		return len(values) > 0
	}
	if len(values) == 0 {
		return predicate.pattern.match("")
	}
	return oneValueMatches(predicate.pattern.re, values) != predicate.pattern.negated
}

// matchValuePredicates is AND across header names.
func matchValuePredicates(predicates []valuePredicate, header http.Header) bool {
	for _, predicate := range predicates {
		if !predicate.matchValues(header[predicate.name]) {
			return false
		}
	}
	return true
}

// matchCookies is AND across cookie names. Names are case-sensitive.
func matchCookies(predicates []valuePredicate, cookies []*http.Cookie) bool {
	for _, predicate := range predicates {
		if !predicate.matchValues(cookieValues(cookies, predicate.name)) {
			return false
		}
	}
	return true
}

// oneValueMatches is true when pattern matches any value (unanchored MatchString).
func oneValueMatches(pattern *regexp.Regexp, values []string) bool {
	for _, value := range values {
		if pattern.MatchString(value) {
			return true
		}
	}
	return false
}

// cookieValues collects values whose names equal name (case-sensitive).
func cookieValues(cookies []*http.Cookie, name string) []string {
	var values []string
	for _, cookie := range cookies {
		if cookie.Name == name {
			values = append(values, cookie.Value)
		}
	}
	return values
}
