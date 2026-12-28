package bouncer

import (
	"net/http"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionstore"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
)

// geoTestRules is a ban of every request with stage afterLapi, plus others.
func geoTestRules(others ...httprule.ActionRule) []httprule.ActionRule {
	geo := httprule.ActionRule{
		Name: "geo", Action: []string{httprule.ActionBan}, Stage: httprule.StageAfterLapi,
		Rule: httprule.Rule{Headers: map[string]string{"X-Country": "!^ES$"}},
	}
	return append([]httprule.ActionRule{geo}, others...)
}

// TestServeHTTP_banRuleAfterLapi proves where a ban rule with stage afterLapi answers: after LAPI, whose own
// answer wins, and before the rate limit, AppSec, ModSec, and the captcha of a captcha rule.
func TestServeHTTP_banRuleAfterLapi(t *testing.T) {
	everyPath := httprule.Rule{Path: "^/"}
	storeKind := func(kind string) func(*testing.T, *legStatesFixture) {
		return func(_ *testing.T, fixture *legStatesFixture) {
			fixture.store.Put(decisionstore.Decision{Scope: decisionscope.ScopeIP, Value: testCaptchaRemoteIP, Kind: kind, Origin: "CAPI", DurationSec: 60})
		}
	}
	unhealthy := func(_ *testing.T, fixture *legStatesFixture) { fixture.lapiClient.SetStreamHealthyForTest(false) }
	cases := []legStatesCase{
		{
			name: "LAPI has no decision", rules: geoTestRules(), wantStatus: http.StatusForbidden,
			wantOn: "a=ban,r=rules,rules=geo,l=ok", wantOff: "a=ban,r=rules",
		},
		{
			name: "LAPI bans", rules: geoTestRules(), prepare: storeKind(decisionscope.BannedValue), wantStatus: http.StatusForbidden,
			wantOn: "a=ban,r=lapi,o=CAPI,rules=geo,l=block", wantOff: "a=ban,r=lapi,o=CAPI",
		},
		{
			name: "LAPI asks for a captcha", captcha: true, rules: geoTestRules(), prepare: storeKind(decisionscope.CaptchaValue), wantStatus: http.StatusOK,
			wantOn: "a=captcha,r=lapi,o=CAPI,rules=geo,l=block", wantOff: "a=captcha,r=lapi,o=CAPI",
		},
		{
			name: "LAPI down, passthrough", rules: geoTestRules(), prepare: unhealthy, wantStatus: http.StatusForbidden,
			change: func(cfg *configuration.Config) { cfg.BouncerLapiFailureAction = configuration.FailureActionPassthrough },
			wantOn: "a=ban,r=rules,rules=geo,l=fail,l-r=stale", wantOff: "a=ban,r=rules",
		},
		{
			name: "LAPI skipped by a rule", wantStatus: http.StatusForbidden,
			rules:  geoTestRules(httprule.ActionRule{Name: "skip", Action: []string{httprule.ActionBypassLapi}, Rule: everyPath}),
			wantOn: "a=ban,r=rules,rules=geo:skip,l=bypass", wantOff: "a=ban,r=rules",
		},
		{
			name: "router without LAPI", legs: Subscriptions{RateLimit: true}, rules: geoTestRules(), wantStatus: http.StatusForbidden,
			wantOn: "a=ban,r=rules,rules=geo,l=off", wantOff: "a=ban,r=rules",
		},
		{
			name: "captcha rule", captcha: true, wantStatus: http.StatusForbidden,
			rules:  geoTestRules(httprule.ActionRule{Name: "gate", Action: []string{httprule.ActionCaptcha}, Rule: everyPath}),
			wantOn: "a=ban,r=rules,rules=geo:gate,l=ok", wantOff: "a=ban,r=rules",
		},
		{
			name: "ban before LAPI", wantStatus: http.StatusForbidden,
			rules:  geoTestRules(httprule.ActionRule{Name: "deny", Action: []string{httprule.ActionBan}, Rule: everyPath}),
			wantOn: "a=ban,r=rules,rules=deny", wantOff: "a=ban,r=rules",
		},
		{
			name: "rule does not match", rules: geoTestRules(),
			request: func(*testing.T, *legStatesFixture) *http.Request {
				req := legStatesRequest(http.MethodGet, "/")
				req.Header.Set("X-Country", "ES")
				return req
			},
			wantOn: "a=pass,l=ok,rl=ok,as=ok,ms=ok",
		},
	}
	for _, testCase := range cases {
		runLegStatesCase(t, testCase)
	}
}

// TestServeHTTP_banRuleAfterLapiIsNotCounted proves the banned request charges no rate-limit bucket.
func TestServeHTTP_banRuleAfterLapiIsNotCounted(t *testing.T) {
	testCase := legStatesCase{rules: geoTestRules()}
	fixture := newLegStatesFixture(t, testCase, legStatesOff())
	if answer := fixture.serve(t, testCase); answer.status != http.StatusForbidden {
		t.Fatalf("status=%d want 403", answer.status)
	}
	if len(fixture.counter.counts) != 0 {
		t.Fatalf("buckets charged: %v", fixture.counter.counts)
	}
}
