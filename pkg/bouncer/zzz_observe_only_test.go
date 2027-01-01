package bouncer

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionstore"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ratelimit"
)

// observedTestBody is the body of the default request of an observed case. It fits modsecBodyLimit (8).
const observedTestBody = "payload"

// The five settings.
func observeAll(cfg *configuration.Config)       { cfg.BouncerObserveOnly = true }
func observeLapi(cfg *configuration.Config)      { cfg.BouncerLapiObserveOnly = true }
func observeRateLimit(cfg *configuration.Config) { cfg.BouncerRateLimitObserveOnly = true }
func observeAppsec(cfg *configuration.Config)    { cfg.BouncerAppsecObserveOnly = true }
func observeModsec(cfg *configuration.Config)    { cfg.BouncerModsecObserveOnly = true }

// withSettings applies several changes to one configuration. A nil change is skipped.
func withSettings(changes ...func(*configuration.Config)) func(*configuration.Config) {
	return func(cfg *configuration.Config) {
		for _, change := range changes {
			if change != nil {
				change(cfg)
			}
		}
	}
}

// postTestBody is a POST that carries observedTestBody.
func postTestBody(*testing.T, *legStatesFixture) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "http://example.com/", strings.NewReader(observedTestBody))
	req.RemoteAddr = testCaptchaRemoteIP + ":1"
	return req
}

// observedCase is one request that a router answers when it enforces, and what it reports when it observes.
type observedCase struct {
	legStatesCase // wantStatus and wantHeader are those of the router that enforces

	setting      func(*configuration.Config) // the setting of the step alone; nil when only bouncerObserveOnly covers it
	wantObserved string
}

// runObservedCase serves the same request on a router that enforces and on the routers that observe. Observing,
// the request reaches next whole, the verdict has the same a, r, o, and b plus m=observe, and nothing of the
// answer is left: no status, page, header, cookie, drop, or provider call.
func runObservedCase(t *testing.T, testCase observedCase) {
	t.Helper()
	if testCase.request == nil {
		testCase.request = postTestBody
	}
	t.Run(testCase.name, func(t *testing.T) {
		enforcing := newLegStatesFixture(t, testCase.legStatesCase, withHeaderName())
		enforced := enforcing.serve(t, testCase.legStatesCase)
		if enforced.status != testCase.wantStatus || enforced.status == 0 {
			t.Fatalf("enforcing: status=%d want %d", enforced.status, testCase.wantStatus)
		}
		assertFinishedVerdict(t, enforced.header, testCase.wantHeader)

		for name, setting := range map[string]func(*configuration.Config){"own setting": testCase.setting, "global": observeAll} {
			if setting == nil {
				continue
			}
			observed := testCase.legStatesCase
			observed.change = withSettings(testCase.change, setting)
			for _, mode := range []legStatesMode{withHeaderName(), withoutHeaderName()} {
				fixture := newLegStatesFixture(t, observed, mode)
				answer := fixture.serve(t, observed)
				label := name + ", " + mode.name
				if answer.status != 0 || answer.body != "origin" {
					t.Fatalf("%s: status=%d body=%q want the answer of next", label, answer.status, answer.body)
				}
				assertNothingAnswered(t, label, fixture, answer)
				if mode.headerName == "" {
					continue
				}
				assertFinishedVerdict(t, answer.header, testCase.wantObserved)
				if got, want := testVerdict(answer.header.Get(legStatesHeader)), testVerdict(testCase.wantHeader)+",m=observe"; got != want {
					t.Fatalf("%s: verdict=%q want the enforced one: %q", label, got, want)
				}
			}
		}
	})
}

// assertNothingAnswered checks that an observed request left no side effect of an answer, and that next got the
// bytes of postTestBody when the case sent them.
func assertNothingAnswered(t *testing.T, label string, fixture *legStatesFixture, answer legStatesAnswer) {
	t.Helper()
	for name := range answer.header {
		if name != legStatesHeader {
			t.Fatalf("%s: header %s=%q left on the response", label, name, answer.header.Values(name))
		}
	}
	if calls := fixture.siteverify.Load(); calls != 0 {
		t.Fatalf("%s: %d calls to the captcha provider", label, calls)
	}
	if dropped := fixture.b.loadedLAPI().TestDroppedTotal(); dropped != 0 {
		t.Fatalf("%s: dropped=%d", label, dropped)
	}
	if fixture.passedBody != "" && fixture.passedBody != observedTestBody && fixture.passedBody != "123456789" {
		t.Fatalf("%s: next read %q", label, fixture.passedBody)
	}
}

// TestObserveOnly_everyAnswer runs every kind of answer of every leg and rule, its failure and backoff actions
// included, enforcing and observing.
func TestObserveOnly_everyAnswer(t *testing.T) {
	const forbidden = http.StatusForbidden
	ban, page := configuration.FailureActionBan, configuration.FailureActionCaptcha
	lapiActions := func(action string) func(*configuration.Config) {
		return func(cfg *configuration.Config) {
			cfg.BouncerLapiFailureAction = action
			cfg.BouncerLapiBackOffAction = action
			cfg.BouncerLapiRedisFailureAction = action
		}
	}
	rateLimitActions := func(action string) func(*configuration.Config) {
		return func(cfg *configuration.Config) {
			cfg.RateLimitFailureAction = action
			cfg.RateLimitBackOffAction = action
		}
	}
	appsecActions := func(action string) func(*configuration.Config) {
		return func(cfg *configuration.Config) {
			cfg.BouncerAppsecFailureAction = action
			cfg.BouncerAppsecBackOffAction = action
		}
	}
	modsecActions := func(action string) func(*configuration.Config) {
		return func(cfg *configuration.Config) {
			cfg.BouncerModsecFailureAction = action
			cfg.BouncerModsecBackOffAction = action
		}
	}
	lapiBackingOff := func(t *testing.T, fixture *legStatesFixture) {
		t.Helper()
		client, _ := trippedLiveLAPI(t)
		bindLiveTestLAPI(fixture.b, client)
	}
	lapiRedisDown := func(t *testing.T, fixture *legStatesFixture) {
		t.Helper()
		store := decisionstore.NewRedis(logger.New("ERROR"), hangUpTestAddress(t), nil, "", "", "observe-only")
		t.Cleanup(store.Close)
		fixture.bindLapiMode(t, configuration.LiveMode, store, liveDecisions("null"))
	}
	lapiStale := func(_ *testing.T, fixture *legStatesFixture) { fixture.lapiClient.SetStreamHealthyForTest(false) }
	lapiMissing := func(_ *testing.T, fixture *legStatesFixture) { fixture.b.lapiLeg.bound.Store((*lapi.Client)(nil)) }
	overLimit := func(bucket ratelimit.BucketRule) (func(*configuration.Config), func(*testing.T, *legStatesFixture)) {
		change := func(cfg *configuration.Config) {
			cfg.RateLimitBuckets = []ratelimit.BucketRule{bucket}
			cfg.RateLimitResponseHeaders = true
		}
		return change, func(_ *testing.T, fixture *legStatesFixture) {
			fixture.b.ServeHTTP(httptest.NewRecorder(), legStatesRequest(http.MethodGet, "/"))
		}
	}
	loginBucket, loginSpent := overLimit(perIPTestBucket("login", 1))
	softBucket, softSpent := overLimit(perIPSoftTestCaptchaBucket(1))
	counterFails := func(err error) func(*testing.T, *legStatesFixture) {
		return func(_ *testing.T, fixture *legStatesFixture) { fixture.counter.err = err }
	}
	redisError := errors.New("redis down")
	appsecBackingOff := func(t *testing.T, fixture *legStatesFixture) {
		t.Helper()
		client, _ := trippedAppSec(t)
		bindTestAppSec(fixture.b, client)
	}
	modsecBackingOff := func(t *testing.T, fixture *legStatesFixture) {
		t.Helper()
		client, _ := trippedModSec(t)
		bindTestModSec(fixture.b, client)
	}
	modsecPage := func(t *testing.T, fixture *legStatesFixture) {
		t.Helper()
		fixture.bindModsec(t, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("X-Sidecar", "1")
			rw.Header().Set("Set-Cookie", "sidecar=1")
			rw.WriteHeader(forbidden)
			_, _ = rw.Write([]byte("sidecar page"))
		})
	}
	challengePage := `{"action":"challenge","http_status":200,"user_body_content":"page","user_cookies":["bot=1"],"user_headers":{"X-Appsec":["1"]}}`

	for _, testCase := range []observedCase{
		// LAPI.
		{legStatesCase{name: "LAPI ban", prepare: seedDecision(decisionscope.BannedValue, "CAPI"), wantStatus: forbidden, wantHeader: "a=ban,r=lapi,o=CAPI,l=block"}, observeLapi, "a=ban,r=lapi,o=CAPI,l=block,rl=ok,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "LAPI captcha", captcha: true, prepare: seedDecision(decisionscope.CaptchaValue, "cscli"), wantStatus: http.StatusOK, wantHeader: "a=captcha,r=lapi,o=cscli,l=block"}, observeLapi, "a=captcha,r=lapi,o=cscli,l=block,rl=ok,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "LAPI captcha without a usable captcha", prepare: seedDecision(decisionscope.CaptchaValue, "cscli"), wantStatus: forbidden, wantHeader: "a=ban,r=captcha-downgrade,l=block"}, observeLapi, "a=ban,r=captcha-downgrade,l=block,rl=ok,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "LAPI failure ban", change: lapiActions(ban), prepare: lapiMissing, wantStatus: forbidden, wantHeader: "a=ban,r=lapi-failure,l=fail,l-r=no-instance"}, observeLapi, "a=ban,r=lapi-failure,l=fail,l-r=no-instance,rl=ok,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "LAPI failure captcha", captcha: true, change: lapiActions(page), prepare: lapiMissing, wantStatus: http.StatusOK, wantHeader: "a=captcha,r=lapi-failure,l=fail,l-r=no-instance"}, observeLapi, "a=captcha,r=lapi-failure,l=fail,l-r=no-instance,rl=ok,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "LAPI stale stream", change: lapiActions(ban), prepare: lapiStale, wantStatus: forbidden, wantHeader: "a=ban,r=stream-unhealthy,l=fail,l-r=stale"}, observeLapi, "a=ban,r=stream-unhealthy,l=fail,l-r=stale,rl=ok,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "LAPI Redis failure", change: lapiActions(ban), prepare: lapiRedisDown, wantStatus: forbidden, wantHeader: "a=ban,r=cache-fail,l=fail,l-r=redis"}, observeLapi, "a=ban,r=cache-fail,l=fail,l-r=redis,rl=ok,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "LAPI backoff ban", change: lapiActions(ban), prepare: lapiBackingOff, wantStatus: forbidden, wantHeader: "a=ban,r=lapi-backoff,l=backoff"}, observeLapi, "a=ban,r=lapi-backoff,l=backoff,rl=ok,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "LAPI backoff captcha", captcha: true, change: lapiActions(page), prepare: lapiBackingOff, wantStatus: http.StatusOK, wantHeader: "a=captcha,r=lapi-backoff,l=backoff"}, observeLapi, "a=captcha,r=lapi-backoff,l=backoff,rl=ok,as=ok,ms=ok,m=observe"},
		// The rate limit.
		{legStatesCase{name: "ratelimit bucket", change: loginBucket, prepare: loginSpent, wantStatus: http.StatusTooManyRequests, wantHeader: "a=ban,r=ratelimit,b=login,l=ok,rl=block"}, observeRateLimit, "a=ban,r=ratelimit,b=login,l=ok,rl=block,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "captcha bucket", captcha: true, change: softBucket, prepare: softSpent, wantStatus: http.StatusOK, wantHeader: "a=captcha,r=ratelimit,b=per-ip-soft,l=ok,rl=block"}, observeRateLimit, "a=captcha,r=ratelimit,b=per-ip-soft,l=ok,rl=block,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "captcha bucket without a usable captcha", change: softBucket, prepare: softSpent, wantStatus: http.StatusTooManyRequests, wantHeader: "a=ban,r=ratelimit,b=per-ip-soft,l=ok,rl=block"}, observeRateLimit, "a=ban,r=ratelimit,b=per-ip-soft,l=ok,rl=block,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "rate-limit failure ban", change: rateLimitActions(ban), prepare: counterFails(redisError), wantStatus: forbidden, wantHeader: "a=ban,r=ratelimit-failure,l=ok,rl=fail,rl-r=redis"}, observeRateLimit, "a=ban,r=ratelimit-failure,l=ok,rl=fail,rl-r=redis,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "rate-limit failure captcha", captcha: true, change: rateLimitActions(page), prepare: counterFails(redisError), wantStatus: http.StatusOK, wantHeader: "a=captcha,r=ratelimit-failure,l=ok,rl=fail,rl-r=redis"}, observeRateLimit, "a=captcha,r=ratelimit-failure,l=ok,rl=fail,rl-r=redis,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "rate-limit backoff ban", change: rateLimitActions(ban), prepare: counterFails(ratelimit.ErrGateSkip), wantStatus: forbidden, wantHeader: "a=ban,r=ratelimit-backoff,l=ok,rl=backoff"}, observeRateLimit, "a=ban,r=ratelimit-backoff,l=ok,rl=backoff,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "rate-limit backoff captcha downgrade", change: rateLimitActions(page), prepare: counterFails(ratelimit.ErrGateSkip), wantStatus: forbidden, wantHeader: "a=ban,r=captcha-downgrade,l=ok,rl=backoff"}, observeRateLimit, "a=ban,r=captcha-downgrade,l=ok,rl=backoff,as=ok,ms=ok,m=observe"},
		// AppSec.
		{legStatesCase{name: "AppSec ban", prepare: appsecVerdict(forbidden, `{"action":"ban","http_status":403}`), wantStatus: forbidden, wantHeader: "a=ban,r=appsec,l=ok,rl=ok,as=block"}, observeAppsec, "a=ban,r=appsec,l=ok,rl=ok,as=block,ms=ok,m=observe"},
		{legStatesCase{name: "AppSec captcha", captcha: true, prepare: appsecVerdict(forbidden, appsecCaptchaEnvelope), wantStatus: http.StatusOK, wantHeader: "a=captcha,r=appsec,l=ok,rl=ok,as=block"}, observeAppsec, "a=captcha,r=appsec,l=ok,rl=ok,as=block,ms=ok,m=observe"},
		{legStatesCase{name: "AppSec challenge", prepare: appsecVerdict(forbidden, challengePage), wantStatus: http.StatusOK, wantHeader: "a=captcha,r=challenge,l=ok,rl=ok,as=block"}, observeAppsec, "a=captcha,r=challenge,l=ok,rl=ok,as=block,ms=ok,m=observe"},
		{legStatesCase{name: "AppSec empty challenge", prepare: appsecVerdict(forbidden, `{"action":"challenge"}`), wantStatus: forbidden, wantHeader: "a=ban,r=appsec-challenge-empty,l=ok,rl=ok,as=block"}, observeAppsec, "a=ban,r=appsec-challenge-empty,l=ok,rl=ok,as=block,ms=ok,m=observe"},
		{legStatesCase{name: "AppSec unknown action", prepare: appsecVerdict(forbidden, `{"action":"tarpit","http_status":403,"user_body_content":"page"}`), wantStatus: forbidden, wantHeader: "a=tarpit,r=appsec,l=ok,rl=ok,as=block"}, observeAppsec, "a=tarpit,r=appsec,l=ok,rl=ok,as=block,ms=ok,m=observe"},
		{legStatesCase{name: "AppSec unknown action with no page", prepare: appsecVerdict(forbidden, `{"action":"tarpit"}`), wantStatus: forbidden, wantHeader: "a=ban,r=appsec-action-empty,l=ok,rl=ok,as=block"}, observeAppsec, "a=ban,r=appsec-action-empty,l=ok,rl=ok,as=block,ms=ok,m=observe"},
		{legStatesCase{name: "AppSec failure ban", change: appsecActions(ban), prepare: bindUnreachableAppsec, wantStatus: forbidden, wantHeader: "a=ban,r=appsec-failure,l=ok,rl=ok,as=fail,as-r=down"}, observeAppsec, "a=ban,r=appsec-failure,l=ok,rl=ok,as=fail,as-r=down,ms=ok,m=observe"},
		{legStatesCase{name: "AppSec failure captcha", captcha: true, change: appsecActions(page), prepare: bindUnreachableAppsec, wantStatus: http.StatusOK, wantHeader: "a=captcha,r=appsec-failure,l=ok,rl=ok,as=fail,as-r=down"}, observeAppsec, "a=captcha,r=appsec-failure,l=ok,rl=ok,as=fail,as-r=down,ms=ok,m=observe"},
		{legStatesCase{name: "AppSec backoff ban", change: appsecActions(ban), prepare: appsecBackingOff, wantStatus: forbidden, wantHeader: "a=ban,r=appsec-backoff,l=ok,rl=ok,as=backoff"}, observeAppsec, "a=ban,r=appsec-backoff,l=ok,rl=ok,as=backoff,ms=ok,m=observe"},
		// ModSec.
		{legStatesCase{name: "ModSec block", prepare: modsecPage, wantStatus: forbidden, wantHeader: "a=ban,r=modsec,l=ok,rl=ok,as=ok,ms=block"}, observeModsec, "a=ban,r=modsec,l=ok,rl=ok,as=ok,ms=block,m=observe"},
		{legStatesCase{name: "ModSec failure ban", change: modsecActions(ban), prepare: bindFailingModsec, wantStatus: forbidden, wantHeader: "a=ban,r=modsec-failure,l=ok,rl=ok,as=ok,ms=fail,ms-r=http-503"}, observeModsec, "a=ban,r=modsec-failure,l=ok,rl=ok,as=ok,ms=fail,ms-r=http-503,m=observe"},
		{legStatesCase{name: "ModSec failure captcha", captcha: true, change: modsecActions(page), prepare: bindFailingModsec, wantStatus: http.StatusOK, wantHeader: "a=captcha,r=modsec-failure,l=ok,rl=ok,as=ok,ms=fail,ms-r=http-503"}, observeModsec, "a=captcha,r=modsec-failure,l=ok,rl=ok,as=ok,ms=fail,ms-r=http-503,m=observe"},
		{legStatesCase{name: "ModSec backoff ban", change: modsecActions(ban), prepare: modsecBackingOff, wantStatus: forbidden, wantHeader: "a=ban,r=modsec-backoff,l=ok,rl=ok,as=ok,ms=backoff"}, observeModsec, "a=ban,r=modsec-backoff,l=ok,rl=ok,as=ok,ms=backoff,m=observe"},
		{legStatesCase{name: "body over the ModSec limit", request: overLimitBodyRequest, wantStatus: http.StatusRequestEntityTooLarge, wantHeader: "a=error,r=body-too-large,l=ok,rl=ok,as=ok"}, observeModsec, "a=error,r=body-too-large,l=ok,rl=ok,as=ok,m=observe"},
		// What only the global setting covers.
		{legStatesCase{name: "ban rule", rules: matchAllRule("deny-admin", httprule.ActionBan), wantStatus: forbidden, wantHeader: "a=ban,r=rules,rules=deny-admin"}, nil, "a=ban,r=rules,rules=deny-admin,l=ok,rl=ok,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "captcha rule", captcha: true, rules: matchAllRule("gate", httprule.ActionCaptcha), wantStatus: http.StatusOK, wantHeader: "a=captcha,r=rules,rules=gate,l=ok,rl=ok,as=ok"}, nil, "a=captcha,r=rules,rules=gate,l=ok,rl=ok,as=ok,ms=ok,m=observe"},
		{legStatesCase{name: "unreadable client address", request: unreadableAddressRequest, wantStatus: http.StatusBadGateway, wantHeader: "a=error,r=client-address"}, nil, "a=error,r=client-address,m=observe"},
	} {
		runObservedCase(t, testCase)
	}
}

// unreadableAddressRequest is postTestBody from an address that is no address.
func unreadableAddressRequest(t *testing.T, fixture *legStatesFixture) *http.Request {
	t.Helper()
	req := postTestBody(t, fixture)
	req.RemoteAddr = "not-a-socket"
	return req
}

// TestObserveOnly_enforcingAnswersCountDrops proves the drop counters this file reads do count: the same LAPI ban
// is a drop when enforced, and processed either way.
func TestObserveOnly_enforcingAnswersCountDrops(t *testing.T) {
	for _, observes := range []bool{false, true} {
		testCase := legStatesCase{prepare: seedDecision(decisionscope.BannedValue, "CAPI"), change: func(cfg *configuration.Config) { cfg.BouncerLapiObserveOnly = observes }}
		fixture := newLegStatesFixture(t, testCase, withHeaderName())
		fixture.serve(t, testCase)
		dropped := fixture.lapiClient.TestDroppedTotal()
		if processed := fixture.lapiClient.TestProcessedCount("ipv4"); (dropped == 0) != observes || processed != 1 {
			t.Fatalf("observes=%v: dropped=%d processed=%d", observes, dropped, processed)
		}
	}
}

// observedRequestCase is one request to a router that observes something, with what happens to it.
type observedRequestCase struct {
	legStatesCase

	wantCookie bool // the answer sets the gate cookie
	wantCalls  int32
	check      func(t *testing.T, fixture *legStatesFixture)
}

// runObservedRequestCases serves each case once, with a header name, and checks the answer, the exact header, the
// gate cookie, and the calls to the captcha provider.
func runObservedRequestCases(t *testing.T, cases []observedRequestCase) {
	t.Helper()
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newLegStatesFixture(t, testCase.legStatesCase, withHeaderName())
			answer := fixture.serve(t, testCase.legStatesCase)
			if answer.status != testCase.wantStatus {
				t.Fatalf("status=%d want %d (0 is next)", answer.status, testCase.wantStatus)
			}
			assertFinishedVerdict(t, answer.header, testCase.wantHeader)
			if got := strings.Contains(answer.header.Get("Set-Cookie"), "crowdsec_captcha_gate"); got != testCase.wantCookie {
				t.Fatalf("gate cookie=%v want %v", got, testCase.wantCookie)
			}
			if calls := fixture.siteverify.Load(); calls != testCase.wantCalls {
				t.Fatalf("captcha provider calls=%d want %d", calls, testCase.wantCalls)
			}
			if testCase.check != nil {
				testCase.check(t, fixture)
			}
		})
	}
}

// bindBoth runs several preparations in order.
func bindBoth(prepares ...func(*testing.T, *legStatesFixture)) func(*testing.T, *legStatesFixture) {
	return func(t *testing.T, fixture *legStatesFixture) {
		t.Helper()
		for _, prepare := range prepares {
			prepare(t, fixture)
		}
	}
}

// TestObserveOnly_severalSteps covers what the header says when more than one step gives a verdict: the first
// observed one, unless a later step really answers.
func TestObserveOnly_severalSteps(t *testing.T) {
	const forbidden = http.StatusForbidden
	banned := seedDecision(decisionscope.BannedValue, "CAPI")
	appsecBan := appsecVerdict(forbidden, `{"action":"ban","http_status":403}`)
	runObservedRequestCases(t, []observedRequestCase{
		{legStatesCase: legStatesCase{name: "nothing would have answered", change: observeAll, wantHeader: "a=pass,l=ok,rl=ok,as=ok,ms=ok"}},
		{legStatesCase: legStatesCase{name: "a global false setting of one leg changes nothing", change: withSettings(observeAll, func(cfg *configuration.Config) { cfg.BouncerLapiObserveOnly = false }), prepare: banned, wantHeader: "a=ban,r=lapi,o=CAPI,l=block,rl=ok,as=ok,ms=ok,m=observe"}},
		{legStatesCase: legStatesCase{name: "two observed verdicts", change: withSettings(observeAll, func(cfg *configuration.Config) {
			cfg.RateLimitBuckets = []ratelimit.BucketRule{perIPTestBucket("login", 1)}
		}), prepare: bindBoth(banned, func(_ *testing.T, fixture *legStatesFixture) {
			fixture.b.ServeHTTP(httptest.NewRecorder(), legStatesRequest(http.MethodGet, "/"))
		}), wantHeader: "a=ban,r=lapi,o=CAPI,l=block,rl=block,as=ok,ms=ok,m=observe"}},
		{legStatesCase: legStatesCase{name: "a later leg really blocks", change: observeLapi, prepare: bindBoth(banned, modsecVerdict(forbidden)), wantStatus: forbidden, wantHeader: "a=ban,r=modsec,l=block,rl=ok,as=ok,ms=block"}},
		{legStatesCase: legStatesCase{name: "an earlier leg really blocks", change: observeModsec, prepare: bindBoth(banned, modsecVerdict(forbidden)), wantStatus: forbidden, wantHeader: "a=ban,r=lapi,o=CAPI,l=block"}},
		{legStatesCase: legStatesCase{name: "AppSec and ModSec observed", change: withSettings(observeAppsec, observeModsec), prepare: bindBoth(appsecBan, modsecVerdict(forbidden)), request: postTestBody, wantHeader: "a=ban,r=appsec,l=ok,rl=ok,as=block,ms=block,m=observe"}, check: assertNextReadTestBody},
		{legStatesCase: legStatesCase{name: "observed failure passthrough is a pass", change: observeAppsec, prepare: bindUnreachableAppsec, wantHeader: "a=pass,l=ok,rl=ok,as=fail,as-r=down,ms=ok"}},
		{legStatesCase: legStatesCase{name: "trusted client", change: withSettings(observeAll, func(cfg *configuration.Config) { cfg.BouncerClientTrustedIPs = []string{testCaptchaRemoteIP} }), prepare: banned, wantHeader: "a=pass,r=trusted"}},
	})
}

// assertNextReadTestBody checks that next read the whole body of postTestBody.
func assertNextReadTestBody(t *testing.T, fixture *legStatesFixture) {
	t.Helper()
	if fixture.passedBody != observedTestBody {
		t.Fatalf("next read %q want %q", fixture.passedBody, observedTestBody)
	}
}

// TestObserveOnly_actionRules covers what the observe mode does with the action rules.
func TestObserveOnly_actionRules(t *testing.T) {
	const forbidden = http.StatusForbidden
	banRule := matchAllRule("deny", httprule.ActionBan)
	captchaRule := matchAllRule("gate", httprule.ActionCaptcha)
	runObservedRequestCases(t, []observedRequestCase{
		{legStatesCase: legStatesCase{name: "bypass rule next to an observed ban rule", change: observeAll, rules: append(matchAllRule("deny", httprule.ActionBan), matchAllRule("no-appsec", httprule.ActionBypassAppsec)...), wantHeader: "a=ban,r=rules,rules=deny,l=ok,rl=ok,as=bypass,ms=ok,m=observe"}},
		{legStatesCase: legStatesCase{name: "ModSec judges after an observed captcha rule", captcha: true, change: observeAll, rules: captchaRule, prepare: modsecVerdict(forbidden), wantHeader: "a=captcha,r=rules,rules=gate,l=ok,rl=ok,as=ok,ms=block,m=observe"}},
		{legStatesCase: legStatesCase{name: "observed captcha rule on a solved visitor", captcha: true, change: observeAll, rules: captchaRule, request: clearedGateRequest, wantHeader: "a=pass,rules=gate,l=ok,rl=ok,as=ok,ms=ok"}},
		{legStatesCase: legStatesCase{name: "captcha rule replaces an observed AppSec captcha", captcha: true, change: observeAll, rules: captchaRule, prepare: appsecVerdict(forbidden, appsecCaptchaEnvelope), wantHeader: "a=captcha,r=rules,rules=gate,l=ok,rl=ok,as=block,ms=ok,m=observe"}},
		{legStatesCase: legStatesCase{name: "AppSec setting leaves the captcha rule enforcing", captcha: true, change: observeAppsec, rules: captchaRule, wantStatus: http.StatusOK, wantHeader: "a=captcha,r=rules,rules=gate,l=ok,rl=ok,as=ok"}},
		{legStatesCase: legStatesCase{name: "captcha rule enforces after an observed AppSec ban", captcha: true, change: observeAppsec, rules: captchaRule, prepare: appsecVerdict(forbidden, `{"action":"ban","http_status":403}`), wantStatus: http.StatusOK, wantHeader: "a=captcha,r=rules,rules=gate,l=ok,rl=ok,as=block"}},
		{legStatesCase: legStatesCase{name: "the four leg settings leave a ban rule enforcing", change: withSettings(observeLapi, observeRateLimit, observeAppsec, observeModsec), rules: banRule, wantStatus: forbidden, wantHeader: "a=ban,r=rules,rules=deny"}},
	})
}

// TestObserveOnly_challengePrefix covers AppSec that observes under the challenge prefix: CrowdSec's own answers are
// relayed, everything else is 404, and nothing reaches next.
func TestObserveOnly_challengePrefix(t *testing.T) {
	const forbidden = http.StatusForbidden
	script := targetRequest(http.MethodGet, crowdsecChallengeCallbackPrefix+"challenge.js")
	for name, setting := range map[string]func(*configuration.Config){"own setting": observeAppsec, "global": observeAll} {
		t.Run(name, func(t *testing.T) {
			runObservedRequestCases(t, []observedRequestCase{
				{legStatesCase: legStatesCase{name: "challenge script", change: setting, prepare: appsecVerdict(forbidden, `{"action":"challenge","http_status":200,"user_body_content":"script"}`), request: script, wantStatus: http.StatusOK, wantHeader: "a=captcha,r=challenge,l=ok,rl=ok,as=block"}},
				{legStatesCase: legStatesCase{name: "ban", change: setting, prepare: appsecVerdict(forbidden, `{"action":"ban","http_status":403}`), request: script, wantStatus: http.StatusNotFound, wantHeader: "a=error,r=challenge-unanswered,l=ok,rl=ok,as=block"}},
				{legStatesCase: legStatesCase{name: "unknown action", change: setting, prepare: appsecVerdict(forbidden, `{"action":"tarpit","http_status":403,"user_body_content":"page"}`), request: script, wantStatus: http.StatusNotFound, wantHeader: "a=error,r=challenge-unanswered,l=ok,rl=ok,as=block"}},
				{legStatesCase: legStatesCase{name: "allow", change: setting, request: script, wantStatus: http.StatusNotFound, wantHeader: "a=error,r=challenge-unanswered,l=ok,rl=ok,as=ok"}},
				{legStatesCase: legStatesCase{name: "failure ban", change: withSettings(setting, func(cfg *configuration.Config) {
					cfg.BouncerAppsecFailureAction = configuration.FailureActionBan
				}), prepare: bindUnreachableAppsec, request: script, wantStatus: http.StatusNotFound, wantHeader: "a=error,r=challenge-unanswered,l=ok,rl=ok,as=fail,as-r=down"}},
			})
		})
	}
}

// TestObserveOnly_connectionErrors proves the errors of the client connection are answered while everything
// observes, and replace an observed verdict.
func TestObserveOnly_connectionErrors(t *testing.T) {
	banned := seedDecision(decisionscope.BannedValue, "CAPI")
	for _, bodyError := range clientBodyErrorCases() {
		request := func(t *testing.T, fixture *legStatesFixture) *http.Request {
			t.Helper()
			req := bodyError.request(t, fixture)
			req.RemoteAddr = testCaptchaRemoteIP + ":1"
			return req
		}
		runObservedRequestCases(t, []observedRequestCase{
			{legStatesCase: legStatesCase{name: "AppSec: " + bodyError.name, change: observeAll, prepare: bindBoth(banned, func(t *testing.T, fixture *legStatesFixture) {
				t.Helper()
				bindTestAppSec(fixture.b, oneSecondReadTimeoutAppsec(t, new(atomic.Int32)))
			}), request: request, wantStatus: bodyError.wantStatus, wantHeader: bodyError.wantValue + ",l=block,rl=ok"}},
			{legStatesCase: legStatesCase{name: "ModSec: " + bodyError.name, legs: Subscriptions{LAPI: true, ModSec: true}, change: observeAll, prepare: bindBoth(banned, func(t *testing.T, fixture *legStatesFixture) {
				t.Helper()
				bindTestModSec(fixture.b, oneSecondReadTimeoutModsec(t, new(atomic.Int32)))
			}), request: request, wantStatus: bodyError.wantStatus, wantHeader: bodyError.wantValue + ",l=block,rl=off,as=off"}},
		})
	}
	runObservedRequestCases(t, []observedRequestCase{{legStatesCase: legStatesCase{
		name: "client gone before the counter answers", change: observeAll,
		prepare: bindBoth(banned, func(_ *testing.T, fixture *legStatesFixture) { fixture.counter.block = true }),
		request: func(*testing.T, *legStatesFixture) *http.Request {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return legStatesRequest(http.MethodGet, "/").WithContext(ctx)
		}, wantStatus: statusClientClosedRequest, wantHeader: "a=error,r=client-disconnected,l=block",
	}}})
}

// TestObserveOnly_captchas covers solved visitors, widget assets, and captcha forms on a router that observes.
func TestObserveOnly_captchas(t *testing.T) {
	const found = http.StatusFound
	captchaDecision := seedDecision(decisionscope.CaptchaValue, "cscli")
	softBucket := func(cfg *configuration.Config) {
		cfg.RateLimitBuckets = []ratelimit.BucketRule{perIPSoftTestCaptchaBucket(1)}
	}
	uncharged := func(t *testing.T, fixture *legStatesFixture) {
		t.Helper()
		if takes := fixture.counter.takes.Load(); takes != 0 {
			t.Fatalf("the captcha form was charged %d times", takes)
		}
	}
	streamedForm := func(t *testing.T, fixture *legStatesFixture) *http.Request {
		t.Helper()
		req := captchaFormRequest(false)(t, fixture)
		req.ContentLength = -1
		return req
	}
	const unchecked = "a=captcha,r=unchecked"
	runObservedRequestCases(t, []observedRequestCase{
		{legStatesCase: legStatesCase{name: "solved visitor", captcha: true, change: observeLapi, prepare: captchaDecision, request: clearedGateRequest, wantHeader: "a=pass,l=block,rl=ok,as=ok,ms=ok"}},
		{legStatesCase: legStatesCase{name: "widget asset", captcha: true, change: observeLapi, prepare: captchaDecision, request: targetRequest(http.MethodGet, testCaptchaWidgetAsset), wantHeader: "a=pass,l=block,rl=bypass,as=ok,ms=ok"}},
		{legStatesCase: legStatesCase{name: "form posted after the switch", legs: Subscriptions{LAPI: true}, captcha: true, change: observeAll, prepare: captchaDecision, request: captchaFormRequest(false), wantStatus: found, wantHeader: unchecked + ",l=block,rl=off,as=off,ms=off"}},
		{legStatesCase: legStatesCase{name: "form of a solved visitor", legs: Subscriptions{LAPI: true}, captcha: true, change: observeAll, prepare: captchaDecision, request: captchaFormRequest(true), wantStatus: found, wantHeader: unchecked + ",l=block,rl=off,as=off,ms=off"}},
		{legStatesCase: legStatesCase{name: "form with the rate limit observed is not charged", legs: Subscriptions{RateLimit: true}, captcha: true, change: withSettings(observeRateLimit, softBucket), request: captchaFormRequest(false), wantStatus: found, wantHeader: unchecked + ",l=off,rl=bypass,as=off,ms=off"}, check: uncharged},
		{legStatesCase: legStatesCase{name: "form with AppSec observed", legs: Subscriptions{AppSec: true}, captcha: true, change: observeAppsec, request: captchaFormRequest(false), wantStatus: found, wantHeader: unchecked + ",l=off,rl=off,as=ok,ms=off"}},
		{legStatesCase: legStatesCase{name: "another leg still validates the form", legs: Subscriptions{LAPI: true, AppSec: true}, captcha: true, change: observeAppsec, prepare: captchaDecision, request: captchaFormRequest(false), wantStatus: found, wantHeader: "a=captcha,r=solved,l=block"}, wantCookie: true, wantCalls: 1},
		{legStatesCase: legStatesCase{name: "a later leg still validates the form", legs: Subscriptions{LAPI: true, AppSec: true}, captcha: true, change: observeLapi, prepare: captchaDecision, request: captchaFormRequest(false), wantStatus: found, wantHeader: "a=captcha,r=solved,l=block,rl=off,as=ok"}, wantCookie: true, wantCalls: 1},
		{legStatesCase: legStatesCase{name: "bypassCaptcha rule", legs: Subscriptions{LAPI: true}, captcha: true, change: observeAll, rules: matchAllRule("api", httprule.ActionBypassCaptcha), prepare: captchaDecision, request: captchaFormRequest(false), wantHeader: "a=pass,rules=api,l=block,rl=off,as=off,ms=off"}},
		{legStatesCase: legStatesCase{name: "router with no captcha", legs: Subscriptions{LAPI: true}, change: observeAll, request: captchaFormRequest(false), wantHeader: "a=pass,l=ok,rl=off,as=off,ms=off"}},
		{legStatesCase: legStatesCase{name: "form with no Content-Length is not read for the marker", legs: Subscriptions{LAPI: true}, captcha: true, change: observeAll, prepare: captchaDecision, request: streamedForm, wantHeader: "a=captcha,r=lapi,o=cscli,l=block,rl=off,as=off,ms=off,m=observe"}},
		{legStatesCase: legStatesCase{name: "form with no Content-Length and AppSec observed reports no captcha", legs: Subscriptions{AppSec: true}, captcha: true, change: observeAppsec, request: streamedForm, wantHeader: "a=pass,l=off,rl=off,as=ok,ms=off"}},
		{legStatesCase: legStatesCase{name: "form with no Content-Length that the observed rate limit read", legs: Subscriptions{RateLimit: true}, captcha: true, change: withSettings(observeRateLimit, softBucket), request: streamedForm, wantStatus: found, wantHeader: unchecked + ",l=off,rl=bypass,as=off,ms=off"}, check: uncharged},
		{legStatesCase: legStatesCase{name: "ordinary form", captcha: true, change: observeAll, request: postTestBody, wantHeader: "a=pass,l=ok,rl=ok,as=ok,ms=ok"}, check: assertNextReadTestBody},
		{legStatesCase: legStatesCase{name: "a router that observes nothing forwards the form", legs: Subscriptions{LAPI: true}, captcha: true, request: captchaFormRequest(false), wantHeader: "a=pass,l=ok,rl=off,as=off,ms=off"}},
	})
}

// TestObserveOnly_captchaIPGate covers gate mode ip: a visitor whose address solved the captcha is a pass, and a
// captcha Redis that is down gives the verdict of the owner's outage action.
func TestObserveOnly_captchaIPGate(t *testing.T) {
	for _, testCase := range []struct {
		name         string
		solve, fails bool
		want         string
	}{
		{name: "unsolved", want: "a=captcha,r=lapi,o=cscli,l=block,m=observe"},
		{name: "solved", solve: true, want: "a=pass,l=block"},
		{name: "captcha Redis down", fails: true, want: "a=ban,r=captcha-failure,l=block,m=observe"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			routerCase := legStatesCase{legs: Subscriptions{LAPI: true}, captcha: true, change: observeLapi, prepare: seedDecision(decisionscope.CaptchaValue, "cscli")}
			fixture := newLegStatesFixture(t, routerCase, withHeaderName())
			redis := connectiontest.NewRedis(t)
			captchaClient := testIPGateCaptcha(t, redis, configuration.FailureActionBan)
			bindTestCaptcha(fixture.b, captchaClient)
			if testCase.solve {
				captchaClient.ServeHTTP(httptest.NewRecorder(), testClientRequest(solvedChallengeFormPost(), testCaptchaRemoteIP), "", "", "")
			}
			redis.SetFailing(testCase.fails)
			answer := fixture.serve(t, routerCase)
			want := strings.Replace(testCase.want, ",l=block", ",l=block,rl=off,as=off,ms=off", 1)
			if answer.status != 0 || answer.header.Get(legStatesHeader) != want || answer.header.Get("Set-Cookie") != "" {
				t.Fatalf("status=%d headers=%v want next with %q", answer.status, answer.header, want)
			}
		})
	}
}

// TestObserveOnly_rateLimitChargesAsEnforcing proves an observed rate limit stops its walk at the bucket that
// would have answered.
func TestObserveOnly_rateLimitChargesAsEnforcing(t *testing.T) {
	counts := map[bool]map[string]int64{}
	for _, observes := range []bool{false, true} {
		testCase := legStatesCase{legs: Subscriptions{RateLimit: true}, change: func(cfg *configuration.Config) {
			cfg.BouncerRateLimitObserveOnly = observes
			cfg.RateLimitBuckets = []ratelimit.BucketRule{perIPTestBucket("login", 1), perIPTestBucket("site", 100)}
		}}
		fixture := newLegStatesFixture(t, testCase, withHeaderName())
		for range 3 {
			fixture.serve(t, testCase)
		}
		counts[observes] = fixture.counter.counts
	}
	if len(counts[true]) != 2 {
		t.Fatalf("counters %v want login and site", counts[true])
	}
	for key, want := range counts[false] {
		if counts[true][key] != want {
			t.Fatalf("observing charged %v, enforcing %v", counts[true], counts[false])
		}
	}
}

// TestObserveOnly_rateLimitSendsNoQuotaHeaders proves an observed rate limit announces no limit, within it and over it.
func TestObserveOnly_rateLimitSendsNoQuotaHeaders(t *testing.T) {
	for _, observes := range []bool{false, true} {
		testCase := legStatesCase{legs: Subscriptions{RateLimit: true}, change: func(cfg *configuration.Config) {
			cfg.BouncerRateLimitObserveOnly = observes
			cfg.RateLimitBuckets = []ratelimit.BucketRule{perIPTestBucket("login", 1)}
			cfg.RateLimitQuotaHeaders = true
		}}
		fixture := newLegStatesFixture(t, testCase, withHeaderName())
		for _, step := range []string{"within the limit", "over the limit"} {
			answer := fixture.serve(t, testCase)
			if observes {
				assertNoQuotaHeaders(t, step, answer.header)
				continue
			}
			assertQuotaHeaders(t, step, answer.header, "1", "0")
		}
	}
}

// TestObserveOnly_twoRoutersShareOneLeg proves the mode belongs to the router, not to the shared connection.
func TestObserveOnly_twoRoutersShareOneLeg(t *testing.T) {
	onlyLapi := legStatesCase{legs: Subscriptions{LAPI: true}, prepare: seedDecision(decisionscope.BannedValue, "CAPI")}
	enforcing := newLegStatesFixture(t, onlyLapi, withHeaderName())
	observingCase := onlyLapi
	observingCase.change = observeLapi
	observing := newLegStatesFixture(t, observingCase, withHeaderName())
	bindTestLAPI(observing.b, enforcing.lapiClient)
	if answer := observing.serve(t, observingCase); answer.status != 0 {
		t.Fatalf("the observing router answered %d", answer.status)
	}
	if answer := enforcing.serve(t, onlyLapi); answer.status != http.StatusForbidden {
		t.Fatalf("the enforcing router gave %d want 403", answer.status)
	}
}

// TestObserveOnly_noLogLineForAnObservedVerdict proves an observed ban does not log that it beat a captcha
// rule, and adds no line of its own.
func TestObserveOnly_noLogLineForAnObservedVerdict(t *testing.T) {
	for _, observes := range []bool{false, true} {
		testCase := legStatesCase{captcha: true, rules: matchAllRule("gate", httprule.ActionCaptcha), prepare: seedDecision(decisionscope.BannedValue, "CAPI"), change: func(cfg *configuration.Config) {
			cfg.BouncerObserveOnly = observes
		}}
		fixture := newLegStatesFixture(t, testCase, withHeaderName())
		log, sink := newTestLogSink(slog.LevelDebug)
		fixture.b.log = log
		fixture.serve(t, testCase)
		if got := strings.Contains(sink.String(), "warnCaptchaSuperseded"); got == observes {
			t.Fatalf("observes=%v: warnCaptchaSuperseded logged=%v", observes, got)
		}
		if observes && sink.String() != "" {
			t.Fatalf("an observed verdict logged %s", sink.String())
		}
	}
}

// TestObserveOnly_startupWarn covers the one WARN of a router that observes.
func TestObserveOnly_startupWarn(t *testing.T) {
	twoLegs := Subscriptions{LAPI: true, ModSec: true}
	for _, testCase := range []struct {
		name         string
		legs         Subscriptions
		change       func(*configuration.Config)
		wantObserved []string // nil: no WARN
		wantNotInUse []string
		wantNote     bool
	}{
		{name: "nothing observes", legs: twoLegs},
		{name: "global on a router with two legs", legs: twoLegs, change: observeAll, wantObserved: []string{"rules", "lapi", "modsec"}},
		{name: "two legs", legs: Subscriptions{LAPI: true, RateLimit: true, AppSec: true, ModSec: true}, change: withSettings(observeRateLimit, observeAppsec), wantObserved: []string{"ratelimit", "appsec"}},
		{name: "no header name", legs: twoLegs, change: withSettings(observeLapi, func(cfg *configuration.Config) { cfg.BouncerRemediationHeadersCustomName = "" }), wantObserved: []string{"lapi"}, wantNote: true},
		{name: "setting on a leg that is not used", legs: Subscriptions{LAPI: true}, change: observeModsec, wantObserved: []string{}, wantNotInUse: []string{"modsec"}},
		{name: "settings on three legs that are not used", legs: Subscriptions{ModSec: true}, change: withSettings(observeLapi, observeRateLimit, observeAppsec), wantObserved: []string{}, wantNotInUse: []string{"lapi", "ratelimit", "appsec"}},
		{name: "disabled bouncer", change: withSettings(observeAll, func(cfg *configuration.Config) { cfg.BouncerEnabled = false })},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			cfg := configuration.New()
			cfg.BouncerEnabled = true
			cfg.BouncerRemediationHeadersCustomName = legStatesHeader
			withSettings(testCase.change)(cfg)
			log, sink := newTestLogSink(slog.LevelWarn)
			b, err := New(http.NotFoundHandler(), "router", cfg, trustedIPCheckers(t, cfg), testCase.legs, log)
			if err != nil {
				t.Fatal(err)
			}
			lines := jsonLinesWithMsg(sink.String(), msgObserveOnly)
			if testCase.wantObserved == nil {
				if len(lines) != 0 || b.observed.any() {
					t.Fatalf("observes=%v WARN %v want none", b.observed.any(), lines)
				}
				return
			}
			if len(lines) != 1 {
				t.Fatalf("WARN lines %v want one", lines)
			}
			record := map[string]any{}
			if err := json.Unmarshal([]byte(lines[0]), &record); err != nil {
				t.Fatal(err)
			}
			assertStringSliceAttr(t, record, "observed", testCase.wantObserved)
			if testCase.wantNotInUse != nil {
				assertStringSliceAttr(t, record, "notInUse", testCase.wantNotInUse)
			} else if _, ok := record["notInUse"]; ok {
				t.Fatalf("notInUse in %s", lines[0])
			}
			if got := record["note"] == noteObservedNotReported; got != testCase.wantNote {
				t.Fatalf("note=%v want it %v", record["note"], testCase.wantNote)
			}
		})
	}
}
