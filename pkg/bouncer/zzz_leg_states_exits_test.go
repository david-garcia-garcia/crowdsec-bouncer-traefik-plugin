package bouncer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ratelimit"
)

// overLimitBodyRequest is a POST over the 8-byte ModSec body limit of these tests.
func overLimitBodyRequest(*testing.T, *legStatesFixture) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", strings.NewReader("123456789"))
	req.RemoteAddr = testCaptchaRemoteIP + ":1"
	return req
}

// TestLegStates_everyExit has one row per way a request leaves ServeHTTP (design 3 of the change). Each row
// runs with and without a header name (runLegStatesCase), so no response leaves with an unfinished value.
func TestLegStates_everyExit(t *testing.T) {
	const (
		forbidden     = http.StatusForbidden
		threeLegsOK   = ",l=ok,rl=ok,as=ok"
		twoLegsOK     = ",l=ok,rl=ok"
		challengePage = `{"action":"challenge","http_status":200,"user_body_content":"page"`
	)
	trusted := func(cfg *configuration.Config) { cfg.BouncerClientTrustedIPs = []string{testCaptchaRemoteIP} }
	lapiBan := seedDecision(decisionscope.BannedValue, "crowdsec")
	lapiCaptcha := seedDecision(decisionscope.CaptchaValue, "cscli")
	onlyLapi := Subscriptions{LAPI: true}
	cases := []legStatesCase{
		{name: "502 client address", request: func(*testing.T, *legStatesFixture) *http.Request {
			req := legStatesRequest(http.MethodGet, "/")
			req.RemoteAddr = "not-a-socket"
			return req
		}, wantStatus: http.StatusBadGateway, wantHeader: "a=error,r=client-address"},
		{name: "trusted client, banned and with a ban rule", change: trusted, rules: matchAllRule("deny", httprule.ActionBan), prepare: lapiBan, wantHeader: "a=pass,r=trusted"},
		{name: "trusted client, one leg", change: trusted, legs: onlyLapi, wantHeader: "a=pass,r=trusted"},
		{name: "allowed", wantHeader: "a=pass" + allLegsOK},
		{name: "ban rule", rules: matchAllRule("deny", httprule.ActionBan), wantStatus: forbidden, wantHeader: "a=ban,r=rules,rules=deny"},
		{name: "ban by GET", prepare: lapiBan, wantStatus: forbidden, wantHeader: "a=ban,r=lapi,o=crowdsec,l=block"},
		{name: "ban by HEAD", prepare: lapiBan, request: targetRequest(http.MethodHead, "/"), wantStatus: forbidden, wantHeader: "a=ban,r=lapi,o=crowdsec,l=block"},
		{name: "ban with no template", prepare: func(t *testing.T, fixture *legStatesFixture) {
			t.Helper()
			lapiBan(t, fixture)
			fixture.b.banTemplate = nil
		}, wantStatus: forbidden, wantHeader: "a=ban,r=lapi,o=crowdsec,l=block"},
		{name: "ban with status 204", change: func(cfg *configuration.Config) { cfg.BouncerRemediationStatusCode = http.StatusNoContent }, prepare: lapiBan, wantStatus: http.StatusNoContent, wantHeader: "a=ban,r=lapi,o=crowdsec,l=block"},
		// The captcha gate.
		{name: "captcha downgrade", legs: onlyLapi, prepare: lapiCaptcha, wantStatus: forbidden, wantHeader: "a=ban,r=captcha-downgrade,l=block"},
		{name: "challenge page", captcha: true, legs: onlyLapi, prepare: lapiCaptcha, wantStatus: http.StatusOK, wantHeader: "a=captcha,r=lapi,o=cscli,l=block"},
		{name: "first solve", captcha: true, legs: onlyLapi, prepare: lapiCaptcha, request: captchaFormRequest(false), wantStatus: http.StatusFound, wantHeader: "a=captcha,r=solved,l=block"},
		{name: "second-tab POST", captcha: true, legs: onlyLapi, prepare: lapiCaptcha, request: captchaFormRequest(true), wantStatus: http.StatusFound, wantHeader: "a=captcha,r=solved,l=block"},
		{name: "widget asset", captcha: true, legs: Subscriptions{LAPI: true, RateLimit: true}, prepare: lapiCaptcha, request: targetRequest(http.MethodGet, testCaptchaWidgetAsset), wantHeader: "a=pass,l=block,rl=bypass,as=off,ms=off"},
		{name: "cleared gate", captcha: true, prepare: lapiCaptcha, request: clearedGateRequest, wantHeader: "a=pass,l=block,rl=ok,as=ok,ms=ok"},
		{name: "bypassCaptcha", captcha: true, rules: matchAllRule("api", httprule.ActionBypassCaptcha), prepare: lapiCaptcha, wantHeader: "a=pass,rules=api,l=block,rl=ok,as=ok,ms=ok"},
		{name: "captcha rule, unsolved", captcha: true, rules: matchAllRule("gate", httprule.ActionCaptcha), wantStatus: http.StatusOK, wantHeader: "a=captcha,r=rules,rules=gate" + threeLegsOK},
		{name: "captcha rule, solved", captcha: true, rules: matchAllRule("gate", httprule.ActionCaptcha), request: clearedGateRequest, wantHeader: "a=pass,rules=gate" + allLegsOK},
		{name: "captcha rule on a router without AppSec", captcha: true, legs: onlyLapi, rules: matchAllRule("gate", httprule.ActionCaptcha), wantStatus: http.StatusOK, wantHeader: "a=captcha,r=rules,rules=gate,l=ok,rl=off,as=off"},
		// A rule that skips legs the router does not use.
		{name: "bypass rule on unused legs", legs: onlyLapi, rules: matchAllRule("no-waf", httprule.ActionBypassRateLimit, httprule.ActionBypassAppsec, httprule.ActionBypassModsec), wantHeader: "a=pass,rules=no-waf,l=ok,rl=off,as=off,ms=off"},
		// The rate limit.
		{name: "rate-limit answer", change: func(cfg *configuration.Config) {
			cfg.RateLimitBuckets = []ratelimit.BucketRule{perIPTestBucket("login", 1)}
		}, prepare: func(_ *testing.T, fixture *legStatesFixture) {
			fixture.b.ServeHTTP(httptest.NewRecorder(), legStatesRequest(http.MethodGet, "/"))
		}, wantStatus: http.StatusTooManyRequests, wantHeader: "a=ban,r=ratelimit,b=login,l=ok,rl=block"},
		{name: "rate-limit challenge form", captcha: true, change: func(cfg *configuration.Config) {
			cfg.RateLimitBuckets = []ratelimit.BucketRule{perIPSoftTestCaptchaBucket(1)}
		}, request: captchaFormRequest(false), wantStatus: http.StatusFound, wantHeader: "a=captcha,r=solved,l=ok,rl=bypass"},
		// AppSec.
		{name: "AppSec ban", prepare: appsecVerdict(forbidden, `{"action":"ban","http_status":403}`), wantStatus: forbidden, wantHeader: "a=ban,r=appsec,l=ok,rl=ok,as=block"},
		{name: "AppSec empty challenge", prepare: appsecVerdict(forbidden, `{"action":"challenge"}`), wantStatus: forbidden, wantHeader: "a=ban,r=appsec-challenge-empty,l=ok,rl=ok,as=block"},
		{name: "AppSec relay by GET", prepare: appsecVerdict(forbidden, challengePage+`}`), wantStatus: http.StatusOK, wantHeader: "a=captcha,r=challenge,l=ok,rl=ok,as=block"},
		{name: "AppSec relay by HEAD", prepare: appsecVerdict(forbidden, challengePage+`}`), request: targetRequest(http.MethodHead, "/"), wantStatus: http.StatusOK, wantHeader: "a=captcha,r=challenge,l=ok,rl=ok,as=block"},
		{name: "AppSec relay of an unknown action", prepare: appsecVerdict(forbidden, `{"action":"tar pit","http_status":403,"user_body_content":"page"}`), wantStatus: forbidden, wantHeader: `a="tar pit",r=appsec,l=ok,rl=ok,as=block`},
		{name: "AppSec relay of an action with no usable character", legs: Subscriptions{AppSec: true}, prepare: appsecVerdict(forbidden, `{"action":"\u00e9","http_status":403,"user_body_content":"page"}`), wantStatus: forbidden, wantHeader: "a=unknown,r=appsec,l=off,rl=off,as=block"},
		{name: "AppSec relay with the same header, canonical", legs: Subscriptions{LAPI: true, AppSec: true}, prepare: appsecVerdict(forbidden, challengePage+`,"user_headers":{"X-Remediation":["theirs","twice"]}}`), wantStatus: http.StatusOK, wantHeader: "a=captcha,r=challenge,l=ok,rl=off,as=block"},
		{name: "AppSec relay with the same header, lower case", legs: Subscriptions{LAPI: true, AppSec: true}, prepare: appsecVerdict(forbidden, challengePage+`,"user_headers":{"x-remediation":["theirs"]}}`), wantStatus: http.StatusOK, wantHeader: "a=captcha,r=challenge,l=ok,rl=off,as=block"},
		{name: "404 unanswered challenge path", request: targetRequest(http.MethodGet, crowdsecChallengeCallbackPrefix+"script.js"), wantStatus: http.StatusNotFound, wantHeader: "a=error,r=challenge-unanswered" + threeLegsOK},
		{name: "404 unanswered challenge path, AppSec down", prepare: bindUnreachableAppsec, request: targetRequest(http.MethodPost, crowdsecChallengeCallbackPrefix+"submit"), wantStatus: http.StatusNotFound, wantHeader: "a=error,r=challenge-unanswered,l=ok,rl=ok,as=fail,as-r=down"},
		// ModSec.
		{name: "413 body over modsecBodyLimit", request: overLimitBodyRequest, wantStatus: http.StatusRequestEntityTooLarge, wantHeader: "a=error,r=body-too-large" + threeLegsOK},
		{name: "ModSec block", prepare: modsecVerdict(forbidden), wantStatus: forbidden, wantHeader: "a=ban,r=modsec,l=ok,rl=ok,as=ok,ms=block"},
		{name: "ModSec block with the same header", prepare: func(t *testing.T, fixture *legStatesFixture) {
			t.Helper()
			fixture.bindModsec(t, func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set(legStatesHeader, "a=sidecar")
				rw.WriteHeader(forbidden)
			})
		}, wantStatus: forbidden, wantHeader: "a=sidecar"},
	}
	// The client-body errors of both WAF legs carry the legs before the failing one.
	for _, bodyError := range clientBodyErrorCases() {
		cases = append(cases,
			legStatesCase{name: "AppSec: " + bodyError.name, prepare: func(t *testing.T, fixture *legStatesFixture) {
				t.Helper()
				bindTestAppSec(fixture.b, oneSecondReadTimeoutAppsec(t, new(atomic.Int32)))
			}, request: bodyError.request, wantStatus: bodyError.wantStatus, wantHeader: bodyError.wantValue + twoLegsOK},
			legStatesCase{name: "ModSec: " + bodyError.name, legs: Subscriptions{LAPI: true, RateLimit: true, ModSec: true}, prepare: func(t *testing.T, fixture *legStatesFixture) {
				t.Helper()
				bindTestModSec(fixture.b, oneSecondReadTimeoutModsec(t, new(atomic.Int32)))
			}, request: bodyError.request, wantStatus: bodyError.wantStatus, wantHeader: bodyError.wantValue + twoLegsOK + ",as=off"})
	}
	for _, testCase := range cases {
		runLegStatesCase(t, testCase)
	}
}

// serveLegStatesWithEarlierHeader serves a clean GET whose response already carries earlier, as an earlier
// middleware leaves it, and returns the values next received.
func serveLegStatesWithEarlierHeader(fixture *legStatesFixture, earlier string) []string {
	rw := httptest.NewRecorder()
	rw.Header().Set(legStatesHeader, earlier)
	fixture.b.ServeHTTP(rw, legStatesRequest(http.MethodGet, "/"))
	return fixture.passedHeader.Values(legStatesHeader)
}

// TestLegStates_earlierHeader proves a value from an earlier middleware is replaced by a router with a header
// name, and untouched without one and by a disabled bouncer.
func TestLegStates_earlierHeader(t *testing.T) {
	const earlier = "from-earlier"
	for _, testCase := range []struct {
		name     string
		mode     legStatesMode
		disabled bool
		want     string
	}{
		{name: "header name", mode: withHeaderName(), want: "a=pass" + allLegsOK},
		{name: "no header name", mode: withoutHeaderName(), want: earlier},
		{name: "disabled bouncer", mode: withHeaderName(), disabled: true, want: earlier},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newLegStatesFixture(t, legStatesCase{}, testCase.mode)
			fixture.b.enabled = !testCase.disabled
			if got := serveLegStatesWithEarlierHeader(fixture, earlier); len(got) != 1 || got[0] != testCase.want {
				t.Fatalf("next received %q want %q", got, testCase.want)
			}
		})
	}
}

// TestLegStates_disabledBouncerReportsNothing proves bouncerEnabled false sets no header.
func TestLegStates_disabledBouncerReportsNothing(t *testing.T) {
	fixture := newLegStatesFixture(t, legStatesCase{change: func(cfg *configuration.Config) { cfg.BouncerEnabled = false }}, withHeaderName())
	fixture.b.ServeHTTP(httptest.NewRecorder(), legStatesRequest(http.MethodGet, "/"))
	if got := fixture.passedHeader.Values(legStatesHeader); !fixture.passed || len(got) != 0 {
		t.Fatalf("passed=%v header=%q want next with no header", fixture.passed, got)
	}
}

// TestLegStates_twoChainedBouncers proves the inner router's value stays when a request passes both.
func TestLegStates_twoChainedBouncers(t *testing.T) {
	inner := newLegStatesFixture(t, legStatesCase{legs: Subscriptions{ModSec: true}}, withHeaderName())
	outer := newLegStatesFixture(t, legStatesCase{legs: Subscriptions{LAPI: true}}, withHeaderName())
	outer.b.next = inner.b
	rw := httptest.NewRecorder()
	outer.b.ServeHTTP(rw, legStatesRequest(http.MethodGet, "/"))
	assertFinishedVerdict(t, rw.Result().Header, "a=pass,l=off,rl=off,as=off,ms=ok")
}

// TestLegStates_requestsDoNotShareStates proves the states of one request never reach the next one.
func TestLegStates_requestsDoNotShareStates(t *testing.T) {
	fixture := newLegStatesFixture(t, legStatesCase{}, withHeaderName())
	for range 3 {
		rw := httptest.NewRecorder()
		fixture.b.ServeHTTP(rw, legStatesRequest(http.MethodGet, "/"))
		assertFinishedVerdict(t, rw.Result().Header, "a=pass"+allLegsOK)
	}
}

// panickingTestCounter is a ratelimit.Counter that panics on every take.
type panickingTestCounter struct{}

// Take panics.
func (panickingTestCounter) Take(context.Context, string, ratelimit.Limit) (ratelimit.Status, error) {
	panic("counter")
}

// TestLegStates_panicLeavesUnfinished proves a panic in a leg leaves the start value on the response, a value
// of its own that is no pass, and no header without a header name.
func TestLegStates_panicLeavesUnfinished(t *testing.T) {
	for _, testCase := range []struct {
		mode legStatesMode
		want []string
	}{
		{withHeaderName(), []string{"a=error,r=unfinished"}},
		{withoutHeaderName(), nil},
	} {
		fixture := newLegStatesFixture(t, legStatesCase{}, testCase.mode)
		cfg := configuration.New()
		cfg.RateLimitBuckets = []ratelimit.BucketRule{perIPTestBucket("per-ip", 100)}
		client, err := ratelimit.NewTestClient(testRateLimitOwnerSettings(cfg), panickingTestCounter{})
		if err != nil {
			t.Fatal(err)
		}
		bindTestRateLimit(fixture.b, client)
		rw := httptest.NewRecorder()
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("the counter must panic through ServeHTTP")
				}
			}()
			fixture.b.ServeHTTP(rw, legStatesRequest(http.MethodGet, "/"))
		}()
		if got := rw.Header().Values(legStatesHeader); !slices.Equal(got, testCase.want) {
			t.Fatalf("header=%q want %q", got, testCase.want)
		}
	}
}

// TestLegStates_writerFunctions checks the join itself: member order, o and b before the leg members, and
// a=unknown for a relayed action with no usable character.
func TestLegStates_writerFunctions(t *testing.T) {
	b := newLegStatesFixture(t, legStatesCase{}, withHeaderName()).b
	rw := httptest.NewRecorder()
	states := b.newLegStates(rw)
	if got := rw.Header().Get(legStatesHeader); got != "a=error,r=unfinished" {
		t.Fatalf("start value: %q", got)
	}
	states.set(&b.lapiLeg, legStateOK)
	states.set(&b.rateLimitLeg, legStateBlock)
	const members = ",l=ok,rl=block"
	for _, testCase := range []struct {
		name  string
		write func()
		want  string
	}{
		{"pass", func() { b.setHeaderBeforeNext(rw, states) }, "a=pass" + members},
		{"origin", func() { b.setRemediationHeader(rw, states, headerKindBan, headerReasonLAPI, "CAPI") }, "a=ban,r=lapi,o=CAPI" + members},
		{"bucket", func() {
			b.setRemediationHeader(rw, states, headerKindBan, headerReasonRateLimit, "plugin:ratelimit:login")
		}, "a=ban,r=ratelimit,b=login" + members},
		{"error", func() { b.setRemediationHeader(rw, states, headerKindError, headerReasonBodyTooLarge, "") }, "a=error,r=body-too-large" + members},
		{"relay of an action with no usable character", func() {
			kind, reason := appsecRelayVerdict("é")
			b.setRemediationHeader(rw, states, kind, reason, "")
		}, "a=unknown,r=appsec" + members},
	} {
		testCase.write()
		if got := rw.Header().Get(legStatesHeader); got != testCase.want {
			t.Fatalf("%s: %q want %q", testCase.name, got, testCase.want)
		}
	}
}

// TestLegStates_noHeaderNameAllocatesNothing proves the header costs no allocation on a router with no header
// name that observes nothing.
func TestLegStates_noHeaderNameAllocatesNothing(t *testing.T) {
	fixture := newLegStatesFixture(t, legStatesCase{}, withoutHeaderName())
	b, lapiClient := fixture.b, fixture.lapiClient
	rw := httptest.NewRecorder()
	allocations := testing.AllocsPerRun(100, func() {
		states := b.newLegStates(rw)
		states.set(&b.lapiLeg, legStateOK)
		b.noteStreamMiss(states, lapiClient)
		states.startStep(b.observed.lapi)
		states.observe(headerKindBan, headerReasonLAPI, "CAPI")
		b.setRemediationHeader(rw, states, headerKindError, headerReasonBodyTooLarge, "")
		b.setHeaderBeforeNext(rw, states)
		_ = states.appendTo(headerValueCaptchaSolved)
	})
	if allocations != 0 || len(rw.Header()) != 0 {
		t.Fatalf("allocations=%v headers=%v want none", allocations, rw.Header())
	}
}
