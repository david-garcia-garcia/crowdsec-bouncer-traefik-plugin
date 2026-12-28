package bouncer

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ratelimit"
)

// TestServeHTTP_captchaRuleAnswersBeforeEveryLeg proves an unsolved visitor gets the captcha of a captcha rule
// whatever the legs would say, and that a solved captcha exempts from none of them.
func TestServeHTTP_captchaRuleAnswersBeforeEveryLeg(t *testing.T) {
	const forbidden = http.StatusForbidden
	gate := matchAllRule("gate", httprule.ActionCaptcha)
	lapiBan := seedDecision(decisionscope.BannedValue, "crowdsec")
	appsecBan := appsecVerdict(forbidden, `{"action":"ban","http_status":403}`)
	unsolved := func(name string, prepare func(*testing.T, *legStatesFixture)) legStatesCase {
		return legStatesCase{name: "unsolved, " + name, captcha: true, rules: gate, prepare: prepare, wantStatus: http.StatusOK, wantOn: "a=captcha,r=rules,rules=gate", wantOff: "a=captcha,r=rules"}
	}
	cases := []legStatesCase{
		unsolved("LAPI bans", lapiBan),
		unsolved("AppSec bans", appsecBan),
		unsolved("ModSec blocks", modsecVerdict(forbidden)),
		{name: "form POST", captcha: true, rules: gate, prepare: lapiBan, request: captchaFormRequest(false), wantStatus: http.StatusFound, wantOn: "a=captcha,r=solved,rules=gate", wantOff: "a=captcha,r=solved"},
		{name: "solved, LAPI bans", captcha: true, rules: gate, prepare: lapiBan, request: clearedGateRequest, wantStatus: forbidden, wantOn: "a=ban,r=lapi,o=crowdsec,rules=gate,l=block", wantOff: "a=ban,r=lapi,o=crowdsec"},
		{name: "solved, AppSec bans", captcha: true, rules: gate, prepare: appsecBan, request: clearedGateRequest, wantStatus: forbidden, wantOn: "a=ban,r=appsec,rules=gate,l=ok,rl=ok,as=block", wantOff: "a=ban,r=appsec"},
		{name: "solved, AppSec asks for a captcha", captcha: true, rules: gate, prepare: appsecVerdict(forbidden, appsecCaptchaEnvelope), request: clearedGateRequest, wantOn: "a=pass,rules=gate,l=ok,rl=ok,as=block,ms=ok"},
		{name: "solved, AppSec sends a challenge", captcha: true, rules: gate, prepare: appsecVerdict(forbidden, `{"action":"challenge","http_status":200,"user_body_content":"page"}`), request: clearedGateRequest, wantOn: "a=pass,rules=gate,l=ok,rl=ok,as=block,ms=ok"},
		{name: "solved, bypassLapi on the same rule", captcha: true, rules: matchAllRule("gate", httprule.ActionCaptcha, httprule.ActionBypassLapi), prepare: lapiBan, request: clearedGateRequest, wantOn: "a=pass,rules=gate,l=bypass,rl=ok,as=ok,ms=ok"},
		{name: "ban rule wins", captcha: true, rules: append(matchAllRule("gate", httprule.ActionCaptcha), matchAllRule("deny", httprule.ActionBan)...), wantStatus: forbidden, wantOn: "a=ban,r=rules,rules=deny", wantOff: "a=ban,r=rules"},
		{name: "router without a captcha", rules: gate, wantStatus: forbidden, wantOn: "a=ban,r=captcha-downgrade,rules=gate", wantOff: "a=ban,r=captcha-downgrade"},
	}
	for _, testCase := range cases {
		runLegStatesCase(t, testCase)
	}
}

// TestServeHTTP_unsolvedCaptchaRuleReachesNoLeg proves the captcha page costs no bucket charge and no AppSec
// query, counts one drop for the rule, and that the request is charged once the captcha is solved.
func TestServeHTTP_unsolvedCaptchaRuleReachesNoLeg(t *testing.T) {
	var queries atomic.Int32
	testCase := legStatesCase{
		captcha: true, rules: matchAllRule("gate", httprule.ActionCaptcha),
		change: func(cfg *configuration.Config) {
			cfg.RateLimitBuckets = []ratelimit.BucketRule{perIPTestBucket("per-ip", 1)}
		},
		prepare: func(t *testing.T, fixture *legStatesFixture) {
			t.Helper()
			lapi.AttachTestMetricsReporter(fixture.lapiClient)
			fixture.bindAppsec(t, func(rw http.ResponseWriter, _ *http.Request) {
				queries.Add(1)
				_, _ = rw.Write([]byte(`{"action":"allow"}`))
			})
		},
	}
	fixture := newLegStatesFixture(t, testCase, legStatesOff())
	for range 3 {
		if answer := fixture.serve(t, testCase); answer.header.Get(legStatesHeader) != "a=captcha,r=rules" {
			t.Fatalf("header=%q want the captcha of the rule", answer.header.Get(legStatesHeader))
		}
	}
	if len(fixture.counter.counts) != 0 || queries.Load() != 0 {
		t.Fatalf("charged=%v AppSec queries=%d want none", fixture.counter.counts, queries.Load())
	}
	if got := fixture.lapiClient.TestDroppedCount(lapi.OriginPluginRules("gate"), "ipv4", "captcha"); got != 3 {
		t.Fatalf("captcha drops=%d want 3", got)
	}
	testCase.request = clearedGateRequest
	if answer := fixture.serve(t, testCase); answer.status != 0 || queries.Load() != 1 {
		t.Fatalf("solved: status=%d AppSec queries=%d want the backend after one query", answer.status, queries.Load())
	}
	if answer := fixture.serve(t, testCase); answer.header.Get(legStatesHeader) != "a=ban,r=ratelimit,b=per-ip" {
		t.Fatalf("solved, over the limit: header=%q want the rate-limit answer", answer.header.Get(legStatesHeader))
	}
}
