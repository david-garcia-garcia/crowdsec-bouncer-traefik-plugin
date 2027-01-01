package httprule

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestMatch_valuePatterns is the match table of header and cookie patterns: a missing name reads as empty,
// a leading ! inverts, and an empty pattern means present.
func TestMatch_valuePatterns(t *testing.T) {
	cases := []struct {
		pattern string
		values  []string
		want    bool
	}{
		{pattern: "^(CN|RU)$", values: []string{"CN"}, want: true},
		{pattern: "^(CN|RU)$", values: []string{"ES"}, want: false},
		{pattern: "^(CN|RU)$", want: false},
		{pattern: "!^(ES|PT)$", values: []string{"ES"}, want: false},
		{pattern: "!^(ES|PT)$", values: []string{"CN"}, want: true},
		{pattern: "!^(ES|PT)$", want: true},
		{pattern: "!^(ES|PT)$", values: []string{""}, want: true},
		{pattern: " ! ^(ES|PT)$ ", values: []string{"CN"}, want: true},
		{pattern: "!^(ES|PT|)$", values: []string{"CN"}, want: true},
		{pattern: "!^(ES|PT|)$", want: false},
		// Repeated name: one hit is enough, so a negated pattern needs none.
		{pattern: "^CN$", values: []string{"ES", "CN"}, want: true},
		{pattern: "!^ES$", values: []string{"CN", "ES"}, want: false},
		{pattern: "!^ES$", values: []string{"CN", "RU"}, want: true},
		{pattern: "^$", want: true},
		{pattern: "^$", values: []string{""}, want: true},
		{pattern: "^$", values: []string{"ES"}, want: false},
		{pattern: ".*", want: true},
		{pattern: ".+", want: false},
		{pattern: "", want: false},
		{pattern: "", values: []string{""}, want: true},
		{pattern: "[!]x", values: []string{"!x"}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.pattern+"/"+strings.Join(tc.values, "+"), func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			for _, value := range tc.values {
				req.Header.Add("X-Value", value)
				req.AddCookie(&http.Cookie{Name: "value", Value: value})
			}
			headerSet := mustNew(t, []Rule{{Headers: map[string]string{"X-Value": tc.pattern}}})
			if got := headerSet.Match(testReq(req)); got != tc.want {
				t.Errorf("header match=%v want %v", got, tc.want)
			}
			cookieSet := mustNew(t, []Rule{{Cookies: map[string]string{"value": tc.pattern}}})
			if got := cookieSet.Match(testReq(req)); got != tc.want {
				t.Errorf("cookie match=%v want %v", got, tc.want)
			}
		})
	}
}

func TestMatch_negatedHostAndPath(t *testing.T) {
	set := mustNew(t, []Rule{{Host: "!^api\\.example\\.com$", Path: "!^/public/"}})
	cases := map[string]bool{
		"http://www.example.com/admin":    true,
		"http://www.example.com/public/a": false,
		"http://API.example.com:443/x":    false,
	}
	for rawURL, want := range cases {
		if got := set.Match(testReq(httptest.NewRequest(http.MethodGet, rawURL, nil))); got != want {
			t.Errorf("%s match=%v want %v", rawURL, got, want)
		}
	}
}

func TestNew_rejectsBadNegationOnEveryPredicate(t *testing.T) {
	for pattern, want := range map[string]string{"!": "empty negation", "!!x": "double negation"} {
		rules := map[string]Rule{
			"method":  {Method: pattern},
			"path":    {Path: pattern},
			"host":    {Host: pattern},
			"headers": {Headers: map[string]string{"X-Value": pattern}},
			"cookies": {Cookies: map[string]string{"value": pattern}},
		}
		for predicate, rule := range rules {
			_, err := New([]Rule{rule})
			if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), predicate) {
				t.Errorf("%s %q: err=%v want %q", predicate, pattern, err, want)
			}
		}
	}
}

// A negated path rule is still a path rule: it skips nothing on a path with more than one reading.
func TestActionSet_foldNegatedPathKeepsAmbiguityCheck(t *testing.T) {
	set := mustNewActionSet(t, []ActionRule{{Name: "not-admin", Action: []string{ActionBypass}, Rule: Rule{Path: "!^/admin"}}})
	if !set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/x", nil))).SkipLapi {
		t.Error("/x must skip LAPI")
	}
	match := set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/x/..;/admin", nil)))
	if match.SkipLapi || match.AmbiguousPathName != "not-admin" {
		t.Errorf("ambiguous path must drop the skip, got %+v", match)
	}
}

func TestWarnMatchesMissingValue(t *testing.T) {
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))
	WarnMatchesMissingValue(log, "bouncerActionRules", "quiet", Rule{
		Path:    ".*",
		Headers: map[string]string{"A": "", "B": "^$", "C": "!^x$", "D": ".+", "E": "("},
	})
	if out.Len() != 0 {
		t.Fatalf("unexpected WARN: %s", out.String())
	}
	WarnMatchesMissingValue(log, "bouncerActionRules", "loud", Rule{
		Headers: map[string]string{"X-Internal": ".*"},
		Cookies: map[string]string{"session": "^[a-f]*$"},
	})
	got := out.String()
	if strings.Count(got, MsgMatchesMissingValue) != 2 {
		t.Fatalf("want 2 WARN lines, got: %s", got)
	}
	for _, want := range []string{"setting=bouncerActionRules", "name=loud", "key=X-Internal", "key=session", "predicate=cookies"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
}
