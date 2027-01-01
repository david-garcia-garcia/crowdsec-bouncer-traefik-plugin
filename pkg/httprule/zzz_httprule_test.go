package httprule

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
)

func mustNew(t *testing.T, rules []Rule) *Set {
	t.Helper()
	set, err := New(rules)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestNew_emptyListMatchesNothing(t *testing.T) {
	set := mustNew(t, nil)
	req := httptest.NewRequest(http.MethodGet, "http://example.com/health", nil)
	if set.Match(testReq(req)) {
		t.Fatal("empty list must match nothing")
	}
	if set.Match(clientrequest.Request{}) {
		t.Fatal("nil request must not match")
	}
}

func TestNew_methodOnly(t *testing.T) {
	set := mustNew(t, []Rule{{Method: "^OPTIONS$"}})
	if !set.Match(testReq(httptest.NewRequest(http.MethodOptions, "http://example.com/", nil))) {
		t.Fatal("method-only must match OPTIONS")
	}
	if set.Match(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/", nil))) {
		t.Fatal("method-only must not match GET")
	}
}

func TestNew_bangNegatesMethod(t *testing.T) {
	set := mustNew(t, []Rule{{Method: "!POST"}})
	if !set.Match(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/", nil))) {
		t.Fatal("!POST must match GET")
	}
	if set.Match(testReq(httptest.NewRequest(http.MethodPost, "http://example.com/", nil))) {
		t.Fatal("!POST must not match POST")
	}
}

func TestNew_methodIsCaseSensitive(t *testing.T) {
	set := mustNew(t, []Rule{{Method: "^post$"}})
	if set.Match(testReq(httptest.NewRequest(http.MethodPost, "http://example.com/", nil))) {
		t.Fatal("POST must not match ^post$ unless the operator writes (?i)")
	}
}

func TestNew_rejectsInvalidRE2(t *testing.T) {
	if _, err := New([]Rule{{Method: "!!POST"}}); err == nil || !strings.Contains(err.Error(), "double negation") {
		t.Fatalf("!! must fail New, got %v", err)
	}
	if _, err := New([]Rule{{Method: "!"}}); err == nil || !strings.Contains(err.Error(), "empty negation") {
		t.Fatalf("! must fail New, got %v", err)
	}
	if _, err := New([]Rule{{}}); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("{} must fail New, got %v", err)
	}
	if _, err := New([]Rule{{Method: ".*"}}); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("{method: .*} must fail New, got %v", err)
	}

	if _, err := New([]Rule{{Path: "("}}); err == nil {
		t.Fatal("invalid path RE2 must fail New")
	}
	if _, err := New([]Rule{{Method: "("}}); err == nil {
		t.Fatal("invalid method RE2 must fail New")
	}
	if _, err := New([]Rule{{Headers: map[string]string{"X-Health": "("}}}); err == nil {
		t.Fatal("invalid header RE2 must fail New")
	}
	if _, err := New([]Rule{{Cookies: map[string]string{"session": "("}}}); err == nil {
		t.Fatal("invalid cookie RE2 must fail New")
	}
	if _, err := New([]Rule{{Host: "("}}); err == nil || !strings.Contains(err.Error(), "host") {
		t.Fatalf("invalid host RE2 must fail New naming host, got %v", err)
	}
}

func TestMatch_methodAndPathAreAnd(t *testing.T) {
	set := mustNew(t, []Rule{{Method: "^GET$", Path: "^/healthz$"}})
	if set.Match(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/other", nil))) {
		t.Fatal("GET /other must not match method+path AND")
	}
	if !set.Match(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/healthz", nil))) {
		t.Fatal("GET /healthz must match method+path AND")
	}
	if set.Match(testReq(httptest.NewRequest(http.MethodPost, "http://example.com/healthz", nil))) {
		t.Fatal("POST /healthz must not match method+path AND")
	}
}

func TestMatch_unanchoredPath(t *testing.T) {
	set := mustNew(t, []Rule{{Path: "health"}})
	req := httptest.NewRequest(http.MethodGet, "http://example.com/unhealthy", nil)
	if !set.Match(testReq(req)) {
		t.Fatal("unanchored health must match /unhealthy")
	}
}

func TestMatch_headerAndAndEmptyPresent(t *testing.T) {
	andSet := mustNew(t, []Rule{{Headers: map[string]string{"X-Health": "^ok$", "X-Role": "^probe$"}}})
	okOnly := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	okOnly.Header.Set("X-Health", "ok")
	if andSet.Match(testReq(okOnly)) {
		t.Fatal("header AND must fail when X-Role is missing")
	}
	okAndRole := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	okAndRole.Header.Set("X-Health", "ok")
	okAndRole.Header.Set("X-Role", "probe")
	if !andSet.Match(testReq(okAndRole)) {
		t.Fatal("header AND must match when both names hit")
	}

	presentSet := mustNew(t, []Rule{{Headers: map[string]string{"X-Health": ""}}})
	missing := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	if presentSet.Match(testReq(missing)) {
		t.Fatal("empty header pattern must not match a missing header")
	}
	present := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	present.Header.Set("X-Health", "anything")
	if !presentSet.Match(testReq(present)) {
		t.Fatal("empty header pattern must match a present header")
	}
}

func TestMatch_cookieNamesAreCaseSensitive(t *testing.T) {
	set := mustNew(t, []Rule{{Cookies: map[string]string{"session": "^[a-f0-9]+$"}}})
	wrongCase := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	wrongCase.AddCookie(&http.Cookie{Name: "Session", Value: "abc"})
	if set.Match(testReq(wrongCase)) {
		t.Fatal("cookie Session must not match name session")
	}
	rightCase := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	rightCase.AddCookie(&http.Cookie{Name: "session", Value: "abc"})
	if !set.Match(testReq(rightCase)) {
		t.Fatal("cookie session must match")
	}
}

func TestNew_hostOnly(t *testing.T) {
	set := mustNew(t, []Rule{{Host: "^example.com$"}})
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	if !set.Match(testReq(req)) {
		t.Fatal("host-only must match a bare example.com")
	}
}

func TestMatch_hostPortIsStripped(t *testing.T) {
	cases := []struct {
		name, host, rawURL string
	}{
		{name: "ipv4", host: "^example.com$", rawURL: "http://example.com:443/"},
		{name: "ipv6", host: "^::1$", rawURL: "http://[::1]:443/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			set := mustNew(t, []Rule{{Host: tc.host}})
			req := httptest.NewRequest(http.MethodGet, tc.rawURL, nil)
			if !set.Match(testReq(req)) {
				t.Fatalf("host must match after stripping the port from %s", tc.rawURL)
			}
		})
	}
}

func TestMatch_hostAndPathAreAnd(t *testing.T) {
	set := mustNew(t, []Rule{{Host: "^example.com$", Path: "^/healthz$"}})
	wrongPath := httptest.NewRequest(http.MethodGet, "http://example.com/other", nil)
	if set.Match(testReq(wrongPath)) {
		t.Fatal("host+path AND must fail when the path misses")
	}
	ok := httptest.NewRequest(http.MethodGet, "http://example.com/healthz", nil)
	if !set.Match(testReq(ok)) {
		t.Fatal("host+path AND must match example.com /healthz")
	}
}

func TestMatch_nonMatchingHostDoesNotBypass(t *testing.T) {
	set := mustNew(t, []Rule{{Host: "^probe.example$"}})
	req := httptest.NewRequest(http.MethodGet, "http://other.example/", nil)
	if set.Match(testReq(req)) {
		t.Fatal("non-matching host must not match")
	}
}

func mustNewActionSet(t *testing.T, rules []ActionRule) *ActionSet {
	t.Helper()
	set, err := NewActionSet(rules)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestMatching_returnsEveryHitInOrder(t *testing.T) {
	set := mustNew(t, []Rule{{Path: "^/ab"}, {Path: "^/a"}, {Path: "^/ab"}})
	req := httptest.NewRequest(http.MethodGet, "http://example.com/ab", nil)
	got := set.Matching(testReq(req))
	if len(got) != 3 || got[0] != 0 || got[1] != 1 || got[2] != 2 {
		t.Fatalf("Matching=%v want [0 1 2]", got)
	}
	if !set.Match(testReq(req)) {
		t.Fatal("Match dest first-wins must still be true")
	}
}

func TestMatching_emptyListAndNilRequest(t *testing.T) {
	set := mustNew(t, nil)
	req := httptest.NewRequest(http.MethodGet, "http://example.com/health", nil)
	if hits := set.Matching(testReq(req)); hits != nil {
		t.Fatalf("empty list Matching=%v want nil", hits)
	}
	if hits := set.Matching(clientrequest.Request{}); hits != nil {
		t.Fatalf("nil request Matching=%v want nil", hits)
	}
	var nilSet *Set
	if hits := nilSet.Matching(testReq(req)); hits != nil {
		t.Fatalf("nil set Matching=%v want nil", hits)
	}
}

func TestNewActionSet_emptyListMatchesNothing(t *testing.T) {
	set := mustNewActionSet(t, nil)
	req := httptest.NewRequest(http.MethodGet, "http://example.com/health", nil)
	if hits := set.Matching(testReq(req)); len(hits) != 0 {
		t.Fatalf("empty ActionSet Matching=%v", hits)
	}
}

func TestNewActionSet_rejectsNameAndAction(t *testing.T) {
	tests := []struct {
		name    string
		rules   []ActionRule
		wantErr string
	}{
		{name: "empty name", rules: []ActionRule{{Action: []string{ActionBypass}, Rule: Rule{Path: "^/x$"}}}, wantErr: "name: empty"},
		{name: "colon in name", rules: []ActionRule{{Name: "a:b", Action: []string{ActionBypass}, Rule: Rule{Path: "^/x$"}}}, wantErr: "name: contains colon"},
		{name: "duplicate name", rules: []ActionRule{
			{Name: "healthz", Action: []string{ActionBypass}, Rule: Rule{Path: "^/a$"}},
			{Name: "healthz", Action: []string{ActionBypass}, Rule: Rule{Path: "^/b$"}},
		}, wantErr: "name: duplicate"},
		{name: "empty action", rules: []ActionRule{{Name: "x", Rule: Rule{Path: "^/x$"}}}, wantErr: "action: empty"},
		{name: "unknown token", rules: []ActionRule{{Name: "x", Action: []string{"pass"}, Rule: Rule{Path: "^/x$"}}}, wantErr: `action: unknown "pass"`},
		{name: "duplicate token", rules: []ActionRule{{Name: "x", Action: []string{ActionBypass, ActionBypass}, Rule: Rule{Path: "^/x$"}}}, wantErr: "action: duplicate"},
		{name: "ban with skip", rules: []ActionRule{{Name: "x", Action: []string{ActionBan, ActionBypass}, Rule: Rule{Path: "^/x$"}}}, wantErr: "action: ban must be alone"},
		{name: "ban with captcha", rules: []ActionRule{{Name: "x", Action: []string{ActionBan, ActionCaptcha}, Rule: Rule{Path: "^/x$"}}}, wantErr: "action: ban must be alone"},
		{name: "ban with bypassCaptcha", rules: []ActionRule{{Name: "x", Action: []string{ActionBan, ActionBypassCaptcha}, Rule: Rule{Path: "^/x$"}}}, wantErr: "action: ban must be alone"},
		{name: "captcha with bypassCaptcha", rules: []ActionRule{{Name: "x", Action: []string{ActionCaptcha, ActionBypassCaptcha}, Rule: Rule{Path: "^/x$"}}}, wantErr: "action: captcha with bypassCaptcha"},
		{name: "fully empty predicates", rules: []ActionRule{{Name: "x", Action: []string{ActionBypass}}}, wantErr: "empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewActionSet(tt.rules)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err=%v want %q", err, tt.wantErr)
			}
			if !strings.Contains(err.Error(), "rule 0:") && !strings.Contains(err.Error(), "rule 1:") {
				t.Fatalf("want index-prefixed error, got %v", err)
			}
		})
	}
}

func TestNewActionSet_zipsTokensWithMatching(t *testing.T) {
	set := mustNewActionSet(t, []ActionRule{
		{Name: "lapi", Action: []string{ActionBypassLapi}, Rule: Rule{Path: "^/ab"}},
		{Name: "appsec", Action: []string{ActionBypassAppsec}, Rule: Rule{Path: "^/ab"}},
		{Name: "other", Action: []string{ActionBan}, Rule: Rule{Path: "^/nope$"}},
	})
	req := httptest.NewRequest(http.MethodGet, "http://example.com/ab", nil)
	hits := set.Matching(testReq(req))
	if len(hits) != 2 || hits[0] != 0 || hits[1] != 1 {
		t.Fatalf("Matching=%v want [0 1]", hits)
	}
	if !set.SkipLapi(0) || set.SkipAppsec(0) || set.SkipModsec(0) || set.Ban(0) {
		t.Fatal("index 0 must be bypassLapi only")
	}
	if set.SkipLapi(1) || !set.SkipAppsec(1) || set.SkipModsec(1) {
		t.Fatal("index 1 must be bypassAppsec only")
	}
	if set.Name(0) != "lapi" || set.Name(1) != "appsec" {
		t.Fatalf("names %q %q", set.Name(0), set.Name(1))
	}
}

func TestActionSet_fold(t *testing.T) {
	var nilSet *ActionSet
	if got := nilSet.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/", nil))); got != (ActionMatch{}) {
		t.Fatalf("nil set Fold=%+v", got)
	}
	set := mustNewActionSet(t, []ActionRule{
		{Name: "wide-captcha", Action: []string{ActionCaptcha}, Rule: Rule{Path: "^/a"}},
		{Name: "first-ban", Action: []string{ActionBan}, Rule: Rule{Path: "^/ab"}},
		{Name: "second-ban", Action: []string{ActionBan}, Rule: Rule{Path: "^/ab"}},
		{Name: "lapi", Action: []string{ActionBypassLapi}, Rule: Rule{Path: "^/ab"}},
		{Name: "appsec", Action: []string{ActionBypassAppsec}, Rule: Rule{Path: "^/ab"}},
		{Name: "narrow-captcha", Action: []string{ActionCaptcha, ActionBypass}, Rule: Rule{Path: "^/abc"}},
	})
	miss := set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/z", nil)))
	if miss != (ActionMatch{}) {
		t.Fatalf("miss Fold=%+v", miss)
	}
	got := set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/abc", nil)))
	want := ActionMatch{BanName: "first-ban", CaptchaName: "wide-captcha", RuleNames: "first-ban", SkipAppsec: true, SkipLapi: true, SkipModsec: true}
	if got != want {
		t.Fatalf("Fold=%+v want %+v", got, want)
	}
}

func TestNewActionSet_bypassTokenSkipsBothLegs(t *testing.T) {
	set := mustNewActionSet(t, []ActionRule{
		{Name: "challenge-health", Action: []string{ActionCaptcha, ActionBypass}, Rule: Rule{Path: "^/healthz$"}},
	})
	req := httptest.NewRequest(http.MethodGet, "http://example.com/healthz", nil)
	hits := set.Matching(testReq(req))
	if len(hits) != 1 || hits[0] != 0 {
		t.Fatalf("Matching=%v want [0]", hits)
	}
	if !set.SkipLapi(0) || !set.SkipAppsec(0) || !set.SkipModsec(0) || !set.Captcha(0) || set.Ban(0) {
		t.Fatal("bypass must skip LAPI, AppSec, and ModSec and keep captcha")
	}
}

func TestNewActionSet_bypassModsecToken(t *testing.T) {
	set := mustNewActionSet(t, []ActionRule{
		{Name: "healthz", Action: []string{ActionBypassModsec}, Rule: Rule{Path: "^/healthz$"}},
	})
	req := httptest.NewRequest(http.MethodGet, "http://example.com/healthz", nil)
	hits := set.Matching(testReq(req))
	if len(hits) != 1 || hits[0] != 0 {
		t.Fatalf("Matching=%v want [0]", hits)
	}
	if set.SkipLapi(0) || set.SkipAppsec(0) || !set.SkipModsec(0) {
		t.Fatal("bypassModsec must skip only ModSec")
	}
	got := set.Fold(testReq(req))
	if !got.SkipModsec || got.SkipLapi || got.SkipAppsec {
		t.Fatalf("Fold=%+v", got)
	}
}

func TestSingleReadingPath(t *testing.T) {
	for _, tc := range []struct {
		target string
		want   bool
	}{
		{"/", true},
		{"/healthz", true},
		{"/healthz/", true},
		{"/healthz/live", true},
		{"/a-b_c.d~e/f:g@h/!$&'()+,=", true},
		{"/healthz/..;/admin", false},
		{"/healthz;/admin", false},
		{"/healthz/%2E%2E;/admin", false},
		{"/healthz/..%5Cadmin", false},
		{"/healthz%2Fadmin", false},
		{"/healthz/%61dmin", false},
		{"/healthz/%252e%252e/admin", false},
		{"/my%20file", false},
		{"/healthz/../admin", false},
		{"/healthz/./admin", false},
		{"/healthz//admin", false},
		{"/healthz/.../admin", false},
		{"/healthz/*", false},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://example.com"+tc.target, nil)
		if got := SingleReadingPath(req.URL); got != tc.want {
			t.Errorf("SingleReadingPath(%q)=%v want %v (Path=%q RawPath=%q)", tc.target, got, tc.want, req.URL.Path, req.URL.RawPath)
		}
	}
	// Non-origin-form targets: CONNECT host:port and OPTIONS * have no leading '/'.
	for _, target := range []*url.URL{{Path: ""}, {Path: "*"}, {Host: "example.com:443"}} {
		if SingleReadingPath(target) {
			t.Errorf("SingleReadingPath(%#v)=true, want false without a leading '/'", target)
		}
	}
	if SingleReadingPath(nil) {
		t.Error("nil URL must not be a single reading")
	}
}

func TestActionSet_foldAmbiguousPathDropsPathSkipsOnly(t *testing.T) {
	set := mustNewActionSet(t, []ActionRule{
		{Name: "healthz", Action: []string{ActionBypassAppsec, ActionBypassModsec}, Rule: Rule{Path: "^/healthz(/|$)"}},
		{Name: "login-captcha", Action: []string{ActionCaptcha, ActionBypassLapi}, Rule: Rule{Path: "^/healthz/"}},
		{Name: "internal-host", Action: []string{ActionBypassLapi}, Rule: Rule{Host: `^internal\.example$`}},
	})
	clean := set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/healthz/live", nil)))
	if want := (ActionMatch{CaptchaName: "login-captcha", RuleNames: "healthz:login-captcha", SkipAppsec: true, SkipLapi: true, SkipModsec: true}); clean != want {
		t.Fatalf("clean Fold=%+v want %+v", clean, want)
	}
	ambiguous := set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/healthz/..;/admin", nil)))
	if want := (ActionMatch{AmbiguousPathName: "healthz", CaptchaName: "login-captcha", RuleNames: "healthz:login-captcha"}); ambiguous != want {
		t.Fatalf("ambiguous Fold=%+v want %+v", ambiguous, want)
	}
	// A rule without a path predicate does not read the path, so its skip stays.
	hostOnly := set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://internal.example/healthz/..;/admin", nil)))
	if want := (ActionMatch{AmbiguousPathName: "healthz", CaptchaName: "login-captcha", RuleNames: "healthz:login-captcha:internal-host", SkipLapi: true}); hostOnly != want {
		t.Fatalf("host-only Fold=%+v want %+v", hostOnly, want)
	}
}

// TestNewActionSet_bypassCaptchaSkipsNoLeg proves bypassCaptcha is its own token: it skips neither leg,
// and it may share a row with the leg skips.
func TestNewActionSet_bypassCaptchaSkipsNoLeg(t *testing.T) {
	set := mustNewActionSet(t, []ActionRule{
		{Name: "api", Action: []string{ActionBypassCaptcha}, Rule: Rule{Path: "^/api/"}},
		{Name: "api-no-waf", Action: []string{ActionBypassCaptcha, ActionBypassAppsec}, Rule: Rule{Path: "^/api/upload"}},
	})
	if !set.BypassCaptcha(0) || set.SkipLapi(0) || set.SkipAppsec(0) || set.SkipModsec(0) || set.Captcha(0) || set.Ban(0) {
		t.Fatal("bypassCaptcha alone must set only the captcha bypass")
	}
	if !set.BypassCaptcha(1) || set.SkipLapi(1) || !set.SkipAppsec(1) {
		t.Fatal("bypassCaptcha with bypassAppsec must keep both tokens")
	}
	if set.BypassCaptcha(2) || (*ActionSet)(nil).BypassCaptcha(0) {
		t.Fatal("out of range and nil set must report no captcha bypass")
	}
}

// TestActionSet_foldBypassCaptcha proves the first bypassCaptcha row is named, that it clears the
// captcha rule of another matching row, and that a ban row still wins.
func TestActionSet_foldBypassCaptcha(t *testing.T) {
	set := mustNewActionSet(t, []ActionRule{
		{Name: "shop-captcha", Action: []string{ActionCaptcha}, Rule: Rule{Host: `^shop\.example$`}},
		{Name: "api", Action: []string{ActionBypassCaptcha}, Rule: Rule{Path: "^/api/"}},
		{Name: "api-v2", Action: []string{ActionBypassCaptcha}, Rule: Rule{Path: "^/api/v2/"}},
		{Name: "api-admin-ban", Action: []string{ActionBan}, Rule: Rule{Path: "^/api/admin"}},
	})
	outside := set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://shop.example/catalog", nil)))
	if want := (ActionMatch{CaptchaName: "shop-captcha", RuleNames: "shop-captcha"}); outside != want {
		t.Fatalf("outside Fold=%+v want %+v", outside, want)
	}
	api := set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://shop.example/api/v2/items", nil)))
	if want := (ActionMatch{BypassCaptchaName: "api", RuleNames: "shop-captcha:api:api-v2"}); api != want {
		t.Fatalf("api Fold=%+v want %+v", api, want)
	}
	banned := set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://shop.example/api/admin", nil)))
	if want := (ActionMatch{BanName: "api-admin-ban", BypassCaptchaName: "api", RuleNames: "api-admin-ban"}); banned != want {
		t.Fatalf("banned Fold=%+v want %+v", banned, want)
	}
}

// TestActionSet_foldBypassCaptchaIgnoresPathReading proves a bypassCaptcha path row applies its regex
// as written: on a path with more than one reading the captcha bypass stays, while the leg skip of
// the same row is still dropped.
func TestActionSet_foldBypassCaptchaIgnoresPathReading(t *testing.T) {
	set := mustNewActionSet(t, []ActionRule{
		{Name: "api", Action: []string{ActionBypassCaptcha, ActionBypassLapi}, Rule: Rule{Path: "^/api/"}},
	})
	clean := set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/api/items", nil)))
	if want := (ActionMatch{BypassCaptchaName: "api", RuleNames: "api", SkipLapi: true}); clean != want {
		t.Fatalf("clean Fold=%+v want %+v", clean, want)
	}
	for _, target := range []string{"/api/..;/admin", "/api/..%2Fadmin", "/api/..%5Cadmin", "/api/items%20x"} {
		ambiguous := set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://example.com"+target, nil)))
		if want := (ActionMatch{AmbiguousPathName: "api", BypassCaptchaName: "api", RuleNames: "api"}); ambiguous != want {
			t.Errorf("%s Fold=%+v want %+v", target, ambiguous, want)
		}
	}
}

// TestNewActionSet_bypassRateLimitSkipsOnlyTheRateLimit proves the token parses on its own, that bypass
// does not set it, and that ban still has to be alone.
func TestNewActionSet_bypassRateLimitSkipsOnlyTheRateLimit(t *testing.T) {
	set := mustNewActionSet(t, []ActionRule{
		{Name: "health", Action: []string{ActionBypassRateLimit}, Rule: Rule{Path: "^/health$"}},
		{Name: "api", Action: []string{ActionBypass}, Rule: Rule{Path: "^/api/"}},
	})
	if !set.SkipRateLimit(0) || set.SkipLapi(0) || set.SkipAppsec(0) || set.SkipModsec(0) || set.Captcha(0) || set.Ban(0) {
		t.Fatal("bypassRateLimit alone must set only the rate-limit skip")
	}
	if set.SkipRateLimit(1) || !set.SkipLapi(1) || !set.SkipAppsec(1) || !set.SkipModsec(1) {
		t.Fatal("bypass must skip LAPI, AppSec, and ModSec, not the rate limit")
	}
	if set.SkipRateLimit(2) || (*ActionSet)(nil).SkipRateLimit(0) {
		t.Fatal("out of range and nil set must report no rate-limit skip")
	}
	api := set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/api/items", nil)))
	if want := (ActionMatch{RuleNames: "api", SkipAppsec: true, SkipLapi: true, SkipModsec: true}); api != want {
		t.Fatalf("bypass Fold=%+v want %+v", api, want)
	}
	_, err := NewActionSet([]ActionRule{{Name: "x", Action: []string{ActionBan, ActionBypassRateLimit}, Rule: Rule{Path: "^/x$"}}})
	if err == nil || !strings.Contains(err.Error(), "rule 0: action: ban must be alone") {
		t.Fatalf("ban with bypassRateLimit err=%v", err)
	}
}

// TestActionSet_foldBypassRateLimit proves rate-limit skips OR across rows and that a path row on a
// path with more than one reading drops the rate-limit skip like the other leg skips.
func TestActionSet_foldBypassRateLimit(t *testing.T) {
	set := mustNewActionSet(t, []ActionRule{
		{Name: "health", Action: []string{ActionBypassRateLimit}, Rule: Rule{Path: "^/x/"}},
		{Name: "lapi", Action: []string{ActionBypassLapi}, Rule: Rule{Path: "^/x/"}},
	})
	clean := set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/x/y", nil)))
	if want := (ActionMatch{RuleNames: "health:lapi", SkipLapi: true, SkipRateLimit: true}); clean != want {
		t.Fatalf("clean Fold=%+v want %+v", clean, want)
	}
	ambiguous := set.Fold(testReq(httptest.NewRequest(http.MethodGet, "http://example.com/x/..;/y", nil)))
	if want := (ActionMatch{AmbiguousPathName: "health", RuleNames: "health:lapi"}); ambiguous != want {
		t.Fatalf("ambiguous Fold=%+v want %+v", ambiguous, want)
	}
}

// TestNewWithCatchAll_ruleWithNoPredicateMatchesEverything proves the catch-all compile keeps an empty
// row, while New still rejects it and both reject invalid RE2.
func TestNewWithCatchAll_ruleWithNoPredicateMatchesEverything(t *testing.T) {
	set, err := NewWithCatchAll([]Rule{{}, {Path: "^/login$"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/", "/login", "/anything?q=1"} {
		hits := set.Matching(testReq(httptest.NewRequest(http.MethodPost, "http://example.com"+target, nil)))
		if len(hits) == 0 || hits[0] != 0 {
			t.Fatalf("%s Matching=%v want catch-all first", target, hits)
		}
	}
	if _, err := New([]Rule{{}}); err == nil || !strings.Contains(err.Error(), "rule 0: empty") {
		t.Fatalf("New({}) err=%v want rule 0: empty", err)
	}
	for _, build := range []func([]Rule) (*Set, error){New, NewWithCatchAll} {
		if _, err := build([]Rule{{Path: "("}}); err == nil {
			t.Fatal("invalid RE2 must fail both compiles")
		}
	}
}

// TestHostRule_matchesWhateverTheCaseOrTrailingDot proves a host condition cannot be dodged by
// changing the case of the Host header or adding the trailing dot Traefik still routes.
func TestHostRule_matchesWhateverTheCaseOrTrailingDot(t *testing.T) {
	set, err := New([]Rule{{Host: `^rules\.test$`}})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"rules.test", "rules.test:80", "RULES.TEST", "Rules.Test", "rules.test.", "RULES.TEST.:443"} {
		req := httptest.NewRequest(http.MethodGet, "http://placeholder/", nil)
		req.Host = host
		if !set.Match(testReq(req)) {
			t.Errorf("host %q must match the rules.test condition", host)
		}
	}
}

// TestRule_caseInsensitiveOnlyWithTheIFlag proves conditions are case-sensitive and that a leading (?i),
// as the docs tell users to write, makes path, header, cookie and an upper-case host pattern ignore case.
func TestRule_caseInsensitiveOnlyWithTheIFlag(t *testing.T) {
	newReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "http://placeholder/Admin/x", nil)
		req.Host = "Rules.Test"
		req.Header.Set("User-Agent", "SomeBOT/1.0")
		req.AddCookie(&http.Cookie{Name: "role", Value: "ADMIN"})
		return req
	}
	for _, tc := range []struct {
		name string
		rule Rule
		want bool
	}{
		{"path without flag", Rule{Path: `^/admin/`}, false},
		{"path with flag", Rule{Path: `(?i)^/admin/`}, true},
		{"header without flag", Rule{Headers: map[string]string{"User-Agent": `bot`}}, false},
		{"header with flag", Rule{Headers: map[string]string{"User-Agent": `(?i)bot`}}, true},
		{"cookie without flag", Rule{Cookies: map[string]string{"role": `^admin$`}}, false},
		{"cookie with flag", Rule{Cookies: map[string]string{"role": `(?i)^admin$`}}, true},
		{"upper-case host without flag", Rule{Host: `^RULES\.test$`}, false},
		{"upper-case host with flag", Rule{Host: `(?i)^RULES\.test$`}, true},
	} {
		set, err := New([]Rule{tc.rule})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := set.Match(testReq(newReq())); got != tc.want {
			t.Errorf("%s: Match=%v want %v", tc.name, got, tc.want)
		}
	}
}

// testReq wraps httpReq the way the bouncer does, without a client address.
func testReq(httpReq *http.Request) clientrequest.Request {
	return clientrequest.New(httpReq, "", nil)
}
