package bouncer

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionstore"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ratelimit"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

// allLegsOK are the members of the four healthy legs.
const allLegsOK = ",lapi=ok,ratelimit=ok,appsec=ok,modsec=ok"

// matchAllRule is one action rule for every path.
func matchAllRule(name string, tokens ...string) []httprule.ActionRule {
	return []httprule.ActionRule{{Name: name, Action: tokens, Rule: httprule.Rule{Path: "^/"}}}
}

// seedDecision stores one stream decision for the client of these tests.
func seedDecision(kind, origin string) func(*testing.T, *legStatesFixture) {
	return func(_ *testing.T, fixture *legStatesFixture) {
		lapi.SeedLiveSnapshotForTest(fixture.store, testCaptchaRemoteIP, kind, origin, 60)
	}
}

// clearedGateRequest is a GET with the gate cookie of a solved captcha.
func clearedGateRequest(_ *testing.T, fixture *legStatesFixture) *http.Request {
	req := legStatesRequest(http.MethodGet, "/")
	req.AddCookie(&http.Cookie{Name: "crowdsec_captcha_gate", Value: fixture.captchaCookie})
	return req
}

// captchaFormRequest is a challenge-form POST with the marker and a token, with the gate cookie when solved.
func captchaFormRequest(solved bool) func(*testing.T, *legStatesFixture) *http.Request {
	return func(t *testing.T, fixture *legStatesFixture) *http.Request {
		t.Helper()
		cookie := ""
		if solved {
			cookie = fixture.captchaCookie
		}
		req := captchaFormPost(t, url.Values{"crowdsec_captcha_challenge": {"v1"}, "dummy-captcha-response": {"ok"}}, cookie)
		req.RemoteAddr = testCaptchaRemoteIP + ":1"
		return req
	}
}

// targetRequest is a method request for target.
func targetRequest(method, target string) func(*testing.T, *legStatesFixture) *http.Request {
	return func(*testing.T, *legStatesFixture) *http.Request { return legStatesRequest(method, target) }
}

// appsecVerdict makes the AppSec listener answer status and body.
func appsecVerdict(status int, body string) func(*testing.T, *legStatesFixture) {
	return func(t *testing.T, fixture *legStatesFixture) {
		t.Helper()
		fixture.bindAppsec(t, appsecAnswers(status, body))
	}
}

// modsecVerdict makes the sidecar answer status.
func modsecVerdict(status int) func(*testing.T, *legStatesFixture) {
	return func(t *testing.T, fixture *legStatesFixture) {
		t.Helper()
		fixture.bindModsec(t, func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(status) })
	}
}

// TestLegStates_requirementExamples pins the six example values of the requirement on a router with the four legs.
func TestLegStates_requirementExamples(t *testing.T) {
	for _, testCase := range []legStatesCase{
		{name: "All healthy, allowed", wantOn: "a=pass,lapi=ok,ratelimit=ok,appsec=ok,modsec=ok"},
		{
			name: "AppSec backing off, ModSec down, both passthrough",
			prepare: func(t *testing.T, fixture *legStatesFixture) {
				t.Helper()
				client, _ := trippedAppSec(t)
				bindTestAppSec(fixture.b, client)
				bindFailingModsec(t, fixture)
			},
			wantOn: "a=pass,lapi=ok,ratelimit=ok,appsec=backoff,modsec=failure",
		},
		{
			name: "AppSec down (passthrough), ModSec blocks",
			prepare: func(t *testing.T, fixture *legStatesFixture) {
				t.Helper()
				bindUnreachableAppsec(t, fixture)
				modsecVerdict(http.StatusForbidden)(t, fixture)
			},
			wantStatus: http.StatusForbidden,
			wantOn:     "a=ban,r=modsec,lapi=ok,ratelimit=ok,appsec=failure,modsec=blocked",
			wantOff:    "a=ban,r=modsec",
		},
		{
			name:       "ModSec down, failure action ban",
			change:     func(cfg *configuration.Config) { cfg.BouncerModsecFailureAction = configuration.FailureActionBan },
			prepare:    bindFailingModsec,
			wantStatus: http.StatusForbidden,
			wantOn:     "a=ban,r=modsec-failure,lapi=ok,ratelimit=ok,appsec=ok,modsec=failure",
			wantOff:    "a=ban,r=modsec-failure",
		},
		{
			name:   "Rule skips AppSec",
			rules:  matchAllRule("no-appsec", httprule.ActionBypassAppsec),
			wantOn: "a=pass,rules=no-appsec,lapi=ok,ratelimit=ok,appsec=bypass,modsec=ok",
		},
		{
			name: "Two rules match, in list order",
			rules: append(matchAllRule("no-appsec", httprule.ActionBypassAppsec),
				matchAllRule("health", httprule.ActionBypassRateLimit)...),
			wantOn: "a=pass,rules=no-appsec:health,lapi=ok,ratelimit=bypass,appsec=bypass,modsec=ok",
		},
		{
			name:   "Rule name that is not a token",
			rules:  matchAllRule("no waf, \"api\"", httprule.ActionBypassAppsec),
			wantOn: `a=pass,rules="no waf, \"api\"",lapi=ok,ratelimit=ok,appsec=bypass,modsec=ok`,
		},
		{
			name:   "Rule name with no character the header can hold",
			rules:  matchAllRule("ñ", httprule.ActionBypassAppsec),
			wantOn: "a=pass,rules=unknown,lapi=ok,ratelimit=ok,appsec=bypass,modsec=ok",
		},
		{
			name:       "LAPI bans",
			prepare:    seedDecision(decisionscope.BannedValue, "CAPI"),
			wantStatus: http.StatusForbidden,
			wantOn:     "a=ban,r=lapi,o=CAPI,lapi=blocked",
			wantOff:    "a=ban,r=lapi,o=CAPI",
		},
	} {
		runLegStatesCase(t, testCase)
	}
}

// liveDecisions answers a live lookup: decisions for the ip query, and status 500 for a scope query.
func liveDecisions(decisions string) http.HandlerFunc {
	return func(rw http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Get("scope") != "" {
			rw.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = rw.Write([]byte(decisions))
	}
}

const liveBanDecision = `[{"id":1,"origin":"cscli","type":"ban","scope":"Ip","value":"192.0.2.10","duration":"1h","scenario":"manual"}]`

// TestLegStates_lapi covers the LAPI scenarios of "Leg values in the verdict header" on a LAPI-only router.
func TestLegStates_lapi(t *testing.T) {
	onlyLapi := Subscriptions{LAPI: true}
	lapiAction := func(action string) func(*configuration.Config) {
		return func(cfg *configuration.Config) {
			cfg.BouncerLapiFailureAction = action
			cfg.BouncerLapiBackOffAction = action
			cfg.BouncerLapiRedisFailureAction = action
		}
	}
	countryScope := func(cfg *configuration.Config) {
		cfg.BouncerDecisionScopeHeaders = map[string]string{"Country": "X-Country"}
	}
	countryRequest := func(*testing.T, *legStatesFixture) *http.Request {
		req := legStatesRequest(http.MethodGet, "/")
		req.Header.Set("X-Country", "ES")
		return req
	}
	live := func(mode string, handler http.HandlerFunc) func(*testing.T, *legStatesFixture) {
		return func(t *testing.T, fixture *legStatesFixture) {
			t.Helper()
			fixture.bindLapiMode(t, mode, nil, handler)
		}
	}
	down := func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusInternalServerError) }
	noClient := func(_ *testing.T, fixture *legStatesFixture) {
		fixture.b.lapiLeg.bound.Store((*lapi.Client)(nil))
	}
	unhealthy := func(_ *testing.T, fixture *legStatesFixture) { fixture.lapiClient.SetStreamHealthyForTest(false) }
	redisDown := func(t *testing.T, fixture *legStatesFixture) {
		t.Helper()
		store := decisionstore.NewRedis(logger.New("ERROR"), hangUpTestAddress(t), nil, "", "", "leg-states")
		t.Cleanup(store.Close)
		fixture.bindLapiMode(t, configuration.LiveMode, store, liveDecisions("null"))
	}
	backingOff := func(t *testing.T, fixture *legStatesFixture) {
		t.Helper()
		client, _ := trippedLiveLAPI(t)
		bindLiveTestLAPI(fixture.b, client)
	}
	const forbidden = http.StatusForbidden
	for _, testCase := range []legStatesCase{
		// LAPI allows.
		{name: "ok: stream miss", wantOn: "a=pass,lapi=ok"},
		{name: "ok: live miss", prepare: live(configuration.LiveMode, liveDecisions("null")), wantOn: "a=pass,lapi=ok"},
		{name: "ok: none miss", prepare: live(configuration.NoneMode, liveDecisions("null")), wantOn: "a=pass,lapi=ok"},
		{
			name: "ok: cached clean answer",
			prepare: func(t *testing.T, fixture *legStatesFixture) {
				t.Helper()
				live(configuration.LiveMode, liveDecisions("null"))(t, fixture)
				fixture.b.ServeHTTP(httptest.NewRecorder(), legStatesRequest(http.MethodGet, "/"))
				if kind, _, _, err := fixture.b.loadedLAPI().LookupRemediation(testCaptchaRemoteIP, nil, nil); err != nil || kind != decisionscope.NoBannedValue {
					t.Fatalf("cached kind=%q err=%v want the clean answer", kind, err)
				}
			},
			wantOn: "a=pass,lapi=ok",
		},
		{
			name: "ok: decision remapped to pass",
			change: func(cfg *configuration.Config) {
				cfg.BouncerOriginBasedDecisionRemap = map[string]map[string]string{"CAPI": {"ban": "pass"}}
			},
			prepare: seedDecision(decisionscope.BannedValue, "CAPI"),
			wantOn:  "a=pass,lapi=ok",
		},
		// LAPI has a decision.
		{name: "blocked: ban", prepare: seedDecision(decisionscope.BannedValue, "crowdsec"), wantStatus: forbidden, wantOn: "a=ban,r=lapi,o=crowdsec,lapi=blocked", wantOff: "a=ban,r=lapi,o=crowdsec"},
		{name: "blocked: ban while the stream is unhealthy", prepare: func(t *testing.T, fixture *legStatesFixture) {
			t.Helper()
			unhealthy(t, fixture)
			seedDecision(decisionscope.BannedValue, "crowdsec")(t, fixture)
		}, wantStatus: forbidden, wantOn: "a=ban,r=lapi,o=crowdsec,lapi=blocked", wantOff: "a=ban,r=lapi,o=crowdsec"},
		{name: "blocked: captcha", captcha: true, prepare: seedDecision(decisionscope.CaptchaValue, "cscli"), wantStatus: http.StatusOK, wantOn: "a=captcha,r=lapi,o=cscli,lapi=blocked", wantOff: "a=captcha,r=lapi,o=cscli"},
		{name: "blocked: captcha let through by a cleared gate", captcha: true, prepare: seedDecision(decisionscope.CaptchaValue, "cscli"), request: clearedGateRequest, wantOn: "a=pass,lapi=blocked"},
		{name: "blocked: captcha let through by bypassCaptcha", captcha: true, rules: matchAllRule("api", httprule.ActionBypassCaptcha), prepare: seedDecision(decisionscope.CaptchaValue, "cscli"), wantOn: "a=pass,rules=api,lapi=blocked"},
		{name: "blocked: live decision while another query fails", change: countryScope, request: countryRequest, prepare: live(configuration.LiveMode, liveDecisions(liveBanDecision)), wantStatus: forbidden, wantOn: "a=ban,r=lapi,o=cscli,lapi=blocked", wantOff: "a=ban,r=lapi,o=cscli"},
		// LAPI gives no verdict, whatever the action.
		{name: "failure: no client, passthrough", change: lapiAction(configuration.FailureActionPassthrough), prepare: noClient, wantOn: "a=pass,lapi=failure,lapi-reason=no-connection"},
		{name: "failure: no client, ban", prepare: noClient, wantStatus: forbidden, wantOn: "a=ban,r=lapi-failure,lapi=failure,lapi-reason=no-connection", wantOff: "a=ban,r=lapi-failure"},
		{name: "failure: lookup error, passthrough", change: lapiAction(configuration.FailureActionPassthrough), prepare: live(configuration.NoneMode, down), wantOn: "a=pass,lapi=failure,lapi-reason=query-fail"},
		{name: "failure: lookup error, ban", prepare: live(configuration.LiveMode, down), wantStatus: forbidden, wantOn: "a=ban,r=lapi-failure,lapi=failure,lapi-reason=query-fail", wantOff: "a=ban,r=lapi-failure"},
		{name: "failure: scope query error, passthrough", change: func(cfg *configuration.Config) {
			countryScope(cfg)
			lapiAction(configuration.FailureActionPassthrough)(cfg)
		}, request: countryRequest, prepare: live(configuration.LiveMode, liveDecisions("null")), wantOn: "a=pass,lapi=failure,lapi-reason=query-fail"},
		{name: "failure: Redis read error, passthrough", change: lapiAction(configuration.FailureActionPassthrough), prepare: redisDown, wantOn: "a=pass,lapi=failure,lapi-reason=cache-fail"},
		{name: "failure: Redis read error, ban", prepare: redisDown, wantStatus: forbidden, wantOn: "a=ban,r=cache-fail,lapi=failure,lapi-reason=cache-fail", wantOff: "a=ban,r=cache-fail"},
		{name: "failure: unhealthy stream, passthrough", change: lapiAction(configuration.FailureActionPassthrough), prepare: unhealthy, wantOn: "a=pass,lapi=failure,lapi-reason=stream-unhealthy"},
		{name: "failure: unhealthy stream, ban", prepare: unhealthy, wantStatus: forbidden, wantOn: "a=ban,r=stream-unhealthy,lapi=failure,lapi-reason=stream-unhealthy", wantOff: "a=ban,r=stream-unhealthy"},
		{name: "failure: captcha action let through by a cleared gate", captcha: true, change: lapiAction(configuration.FailureActionCaptcha), prepare: unhealthy, request: clearedGateRequest, wantOn: "a=pass,lapi=failure,lapi-reason=stream-unhealthy"},
		{
			name: "failure: miss before the first stream load, and the request passes",
			prepare: func(_ *testing.T, fixture *legStatesFixture) {
				client, _ := lapi.NewTestClient(logger.New("ERROR"))
				client.SetStreamHealthyForTest(true)
				bindTestLAPI(fixture.b, client)
			},
			wantOn: "a=pass,lapi=failure,lapi-reason=stream-not-loaded",
		},
		// A gate skips the leg.
		{name: "backoff: passthrough", change: lapiAction(configuration.FailureActionPassthrough), prepare: backingOff, wantOn: "a=pass,lapi=backoff"},
		{name: "backoff: ban", prepare: backingOff, wantStatus: forbidden, wantOn: "a=ban,r=lapi-backoff,lapi=backoff", wantOff: "a=ban,r=lapi-backoff"},
		// Legs skipped on purpose.
		{name: "bypass: rule", rules: matchAllRule("no-lapi", httprule.ActionBypassLapi), prepare: seedDecision(decisionscope.BannedValue, "crowdsec"), wantOn: "a=pass,rules=no-lapi,lapi=bypass"},
		{name: "bypass: rule wins over a missing connection", rules: matchAllRule("no-lapi", httprule.ActionBypassLapi), prepare: noClient, wantOn: "a=pass,rules=no-lapi,lapi=bypass"},
	} {
		testCase.legs = onlyLapi
		runLegStatesCase(t, testCase)
	}
}

// TestLegStates_rateLimit covers the rate-limit scenarios of "Leg values in the verdict header".
func TestLegStates_rateLimit(t *testing.T) {
	buckets := func(rules ...ratelimit.BucketRule) func(*configuration.Config) {
		return func(cfg *configuration.Config) { cfg.RateLimitBuckets = rules }
	}
	rateLimitAction := func(action string) func(*configuration.Config) {
		return func(cfg *configuration.Config) {
			cfg.RateLimitFailureAction = action
			cfg.RateLimitBackOffAction = action
		}
	}
	logBucket := perIPTestBucket("dry-run", 0)
	logBucket.Action = ratelimit.ActionLog
	logBucket.Requests = 1
	loginBucket := perIPTestBucket("login", 1)
	loginBucket.Path = "^/login$"
	// oneRequestBefore spends the one request of a bucket.
	oneRequestBefore := func(_ *testing.T, fixture *legStatesFixture) {
		fixture.b.ServeHTTP(httptest.NewRecorder(), legStatesRequest(http.MethodGet, "/login"))
	}
	counterError := func(err error) func(*testing.T, *legStatesFixture) {
		return func(_ *testing.T, fixture *legStatesFixture) { fixture.counter.err = err }
	}
	const tooMany = http.StatusTooManyRequests
	for _, testCase := range []legStatesCase{
		{name: "ok: under the limit", wantOn: "a=pass,ratelimit=ok"},
		{name: "ok: no matching bucket", change: buckets(loginBucket), wantOn: "a=pass,ratelimit=ok"},
		{name: "ok: log bucket over its limit", change: buckets(logBucket), prepare: oneRequestBefore, wantOn: "a=pass,ratelimit=ok"},
		{name: "ok: buffered window without Redis", prepare: bindBufferedRateLimitWithoutRedis, wantOn: "a=pass,ratelimit=ok"},
		{name: "blocked: ratelimit bucket", change: buckets(loginBucket), prepare: oneRequestBefore, request: targetRequest(http.MethodGet, "/login"), wantStatus: tooMany, wantOn: "a=ban,r=ratelimit,b=login,ratelimit=blocked", wantOff: "a=ban,r=ratelimit,b=login"},
		{name: "blocked: captcha bucket", captcha: true, change: buckets(perIPSoftTestCaptchaBucket(1)), prepare: oneRequestBefore, wantStatus: http.StatusOK, wantOn: "a=captcha,r=ratelimit,b=per-ip-soft,ratelimit=blocked", wantOff: "a=captcha,r=ratelimit,b=per-ip-soft"},
		{name: "blocked: captcha bucket without a captcha", change: buckets(perIPSoftTestCaptchaBucket(1)), prepare: oneRequestBefore, wantStatus: tooMany, wantOn: "a=ban,r=ratelimit,b=per-ip-soft,ratelimit=blocked", wantOff: "a=ban,r=ratelimit,b=per-ip-soft"},
		{name: "failure: counter error, passthrough", change: rateLimitAction(configuration.FailureActionPassthrough), prepare: counterError(errors.New("redis down")), wantOn: "a=pass,ratelimit=failure"},
		{name: "failure: counter error, ban", change: rateLimitAction(configuration.FailureActionBan), prepare: counterError(errors.New("redis down")), wantStatus: http.StatusForbidden, wantOn: "a=ban,r=ratelimit-failure,ratelimit=failure", wantOff: "a=ban,r=ratelimit-failure"},
		{
			name: "failure: missing owner",
			prepare: func(_ *testing.T, fixture *legStatesFixture) {
				fixture.b.ReceiveRateLimit(reclaim.Published{Value: (*ratelimit.Client)(nil)})
			},
			wantOn: "a=pass,ratelimit=failure",
		},
		{name: "backoff: passthrough", change: rateLimitAction(configuration.FailureActionPassthrough), prepare: counterError(ratelimit.ErrGateSkip), wantOn: "a=pass,ratelimit=backoff"},
		{name: "backoff: ban", change: rateLimitAction(configuration.FailureActionBan), prepare: counterError(ratelimit.ErrGateSkip), wantStatus: http.StatusForbidden, wantOn: "a=ban,r=ratelimit-backoff,ratelimit=backoff", wantOff: "a=ban,r=ratelimit-backoff"},
		{name: "bypass: rule", rules: matchAllRule("no-rate-limit", httprule.ActionBypassRateLimit), wantOn: "a=pass,rules=no-rate-limit,ratelimit=bypass"},
		{name: "bypass: widget asset", captcha: true, request: targetRequest(http.MethodGet, testCaptchaWidgetAsset), wantOn: "a=pass,ratelimit=bypass"},
		{name: "bypass: challenge-form POST", captcha: true, change: buckets(perIPSoftTestCaptchaBucket(1)), request: captchaFormRequest(false), wantStatus: http.StatusFound, wantOn: "a=captcha,r=solved,ratelimit=bypass", wantOff: "a=captcha,r=solved"},
	} {
		testCase.legs = Subscriptions{RateLimit: true}
		runLegStatesCase(t, testCase)
	}
	// A client that left is neither a failure nor a backoff of the rate limit: only the earlier leg has a key.
	clientThatLeft := func(*testing.T, *legStatesFixture) *http.Request {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return legStatesRequest(http.MethodGet, "/").WithContext(ctx)
	}
	for _, action := range []string{configuration.FailureActionPassthrough, configuration.FailureActionBan} {
		for cause, prepare := range map[string]func(*testing.T, *legStatesFixture){
			"while the counter waits":  func(_ *testing.T, fixture *legStatesFixture) { fixture.counter.block = true },
			"while the gate backs off": counterError(ratelimit.ErrGateSkip),
		} {
			runLegStatesCase(t, legStatesCase{
				name:       "no key: client left " + cause + ", " + action,
				legs:       Subscriptions{LAPI: true, RateLimit: true, AppSec: true, ModSec: true},
				change:     rateLimitAction(action),
				prepare:    prepare,
				request:    clientThatLeft,
				wantStatus: statusClientClosedRequest,
				wantOn:     "a=error,r=client-disconnected,lapi=ok",
				wantOff:    "a=error,r=client-disconnected",
			})
		}
	}
	runLegStatesCase(t, legStatesCase{name: "no key: router without the rate limit", legs: Subscriptions{LAPI: true, AppSec: true}, wantOn: "a=pass,lapi=ok,appsec=ok"})
}

// clientBodyErrorCase is one client-body error and the answer of the WAF leg that read the body.
type clientBodyErrorCase struct {
	name       string
	request    func(*testing.T, *legStatesFixture) *http.Request
	wantStatus int
	wantValue  string
}

// clientBodyErrorCases are the client-body errors both WAF legs answer the same way.
func clientBodyErrorCases() []clientBodyErrorCase {
	broken := func(readErr error) func(*testing.T, *legStatesFixture) *http.Request {
		return func(*testing.T, *legStatesFixture) *http.Request {
			return legStatesBodyRequest(failingBodyForDisconnectTest{err: readErr})
		}
	}
	return []clientBodyErrorCase{
		{"client gone", broken(context.Canceled), statusClientClosedRequest, "a=error,r=client-disconnected"},
		{"unreadable body", broken(errors.New("malformed chunked encoding")), http.StatusBadRequest, "a=error,r=client-body-read"},
		{"server read timeout, HTTP/2", broken(os.ErrDeadlineExceeded), http.StatusBadRequest, "a=error,r=server-read-timeout"},
		{"server read timeout, HTTP/1.1", func(*testing.T, *legStatesFixture) *http.Request {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return legStatesBodyRequest(failingBodyForDisconnectTest{err: os.ErrDeadlineExceeded}).WithContext(ctx)
		}, statusClientClosedRequest, "a=error,r=server-read-timeout"},
		{"body read deadline", func(t *testing.T, _ *legStatesFixture) *http.Request {
			t.Helper()
			return stalledTestRequest(t)
		}, http.StatusBadRequest, "a=error,r=body-read-timeout"},
	}
}

// TestLegStates_appsec covers the AppSec scenarios of "Leg values in the verdict header".
func TestLegStates_appsec(t *testing.T) {
	appsecAction := func(action string) func(*configuration.Config) {
		return func(cfg *configuration.Config) {
			cfg.BouncerAppsecFailureAction = action
			cfg.BouncerAppsecBackOffAction = action
		}
	}
	noClient := func(_ *testing.T, fixture *legStatesFixture) {
		bindTestAppSec(fixture.b, nil)
		fixture.b.appsecLeg.subscribed = true
	}
	backingOff := func(t *testing.T, fixture *legStatesFixture) {
		t.Helper()
		client, _ := trippedAppSec(t)
		bindTestAppSec(fixture.b, client)
	}
	page := `"http_status":403,"user_body_content":"page"}`
	captchaRule := matchAllRule("gate", httprule.ActionCaptcha)
	const forbidden = http.StatusForbidden
	cases := []legStatesCase{
		{name: "ok: 200", wantOn: "a=pass,appsec=ok"},
		{name: "ok: 200 with no action", prepare: appsecVerdict(http.StatusOK, `{}`), wantOn: "a=pass,appsec=ok"},
		{name: "ok: 200 that is not JSON", prepare: appsecVerdict(http.StatusOK, `hello`), wantOn: "a=pass,appsec=ok"},
		{name: "ok: oversized 200", prepare: appsecVerdict(http.StatusOK, strings.Repeat("x", 1<<20+1)), wantOn: "a=pass,appsec=ok"},
		{name: "blocked: ban", prepare: appsecVerdict(forbidden, `{"action":"ban","http_status":403}`), wantStatus: forbidden, wantOn: "a=ban,r=appsec,appsec=blocked", wantOff: "a=ban,r=appsec"},
		{name: "blocked: captcha", captcha: true, prepare: appsecVerdict(forbidden, appsecCaptchaEnvelope), wantStatus: http.StatusOK, wantOn: "a=captcha,r=appsec,appsec=blocked", wantOff: "a=captcha,r=appsec"},
		{name: "blocked: challenge", prepare: appsecVerdict(forbidden, `{"action":"challenge",`+page), wantStatus: forbidden, wantOn: "a=captcha,r=challenge,appsec=blocked", wantOff: "a=captcha,r=challenge"},
		{name: "blocked: unknown action", prepare: appsecVerdict(forbidden, `{"action":"tarpit",`+page), wantStatus: forbidden, wantOn: "a=tarpit,r=appsec,appsec=blocked", wantOff: "a=tarpit,r=appsec"},
		{name: "blocked: unknown action with no page", prepare: appsecVerdict(forbidden, `{"action":"tarpit"}`), wantStatus: forbidden, wantOn: "a=ban,r=appsec-action-empty,appsec=blocked", wantOff: "a=ban,r=appsec-action-empty"},
		{name: "backoff: passthrough", prepare: backingOff, wantOn: "a=pass,appsec=backoff"},
		{name: "backoff: ban", change: appsecAction(configuration.FailureActionBan), prepare: backingOff, wantStatus: forbidden, wantOn: "a=ban,r=appsec-backoff,appsec=backoff", wantOff: "a=ban,r=appsec-backoff"},
		{name: "backoff: captcha let through by a cleared gate", captcha: true, change: appsecAction(configuration.FailureActionCaptcha), prepare: backingOff, request: clearedGateRequest, wantOn: "a=pass,appsec=backoff"},
		{name: "failure: captcha", captcha: true, change: appsecAction(configuration.FailureActionCaptcha), prepare: bindUnreachableAppsec, wantStatus: http.StatusOK, wantOn: "a=captcha,r=appsec-failure,appsec=failure", wantOff: "a=captcha,r=appsec-failure"},
		{name: "bypass: rule", rules: matchAllRule("no-appsec", httprule.ActionBypassAppsec), wantOn: "a=pass,rules=no-appsec,appsec=bypass"},
		{name: "bypass: rule wins over a missing connection", rules: matchAllRule("no-appsec", httprule.ActionBypassAppsec), prepare: noClient, wantOn: "a=pass,rules=no-appsec,appsec=bypass"},
		// A captcha action rule: AppSec runs first and keeps its own state.
		{name: "captcha rule: ok", captcha: true, rules: captchaRule, wantStatus: http.StatusOK, wantOn: "a=captcha,r=rules,rules=gate,appsec=ok", wantOff: "a=captcha,r=rules"},
		{name: "captcha rule: blocked by a captcha verdict", captcha: true, rules: captchaRule, prepare: appsecVerdict(forbidden, appsecCaptchaEnvelope), wantStatus: http.StatusOK, wantOn: "a=captcha,r=rules,rules=gate,appsec=blocked", wantOff: "a=captcha,r=rules"},
		{name: "captcha rule: failure", captcha: true, rules: captchaRule, prepare: bindUnreachableAppsec, wantStatus: http.StatusOK, wantOn: "a=captcha,r=rules,rules=gate,appsec=failure", wantOff: "a=captcha,r=rules"},
		{name: "captcha rule: backoff", captcha: true, rules: captchaRule, prepare: backingOff, wantStatus: http.StatusOK, wantOn: "a=captcha,r=rules,rules=gate,appsec=backoff", wantOff: "a=captcha,r=rules"},
		{name: "captcha rule: bypass", captcha: true, rules: matchAllRule("gate", httprule.ActionCaptcha, httprule.ActionBypassAppsec), wantStatus: http.StatusOK, wantOn: "a=captcha,r=rules,rules=gate,appsec=bypass", wantOff: "a=captcha,r=rules"},
	}
	// AppSec gives no verdict: passthrough and ban for each cause.
	for cause, prepare := range map[string]func(*testing.T, *legStatesFixture){
		"no client":         noClient,
		"unreachable":       bindUnreachableAppsec,
		"401":               appsecVerdict(http.StatusUnauthorized, ""),
		"500":               appsecVerdict(http.StatusInternalServerError, ""),
		"unexpected status": appsecVerdict(http.StatusTeapot, ""),
	} {
		cases = append(cases,
			legStatesCase{name: "failure: " + cause + ", passthrough", prepare: prepare, wantOn: "a=pass,appsec=failure"},
			legStatesCase{name: "failure: " + cause + ", ban", change: appsecAction(configuration.FailureActionBan), prepare: prepare, wantStatus: forbidden, wantOn: "a=ban,r=appsec-failure,appsec=failure", wantOff: "a=ban,r=appsec-failure"})
	}
	// A 403 with no readable action is a ban with either failure action.
	for _, action := range []string{configuration.FailureActionPassthrough, configuration.FailureActionBan} {
		cases = append(cases, legStatesCase{name: "failure: 403 with no action, " + action, change: appsecAction(action), prepare: appsecVerdict(forbidden, ""), wantStatus: forbidden, wantOn: "a=ban,r=appsec-failure,appsec=failure", wantOff: "a=ban,r=appsec-failure"})
	}
	for _, bodyError := range clientBodyErrorCases() {
		cases = append(cases, legStatesCase{
			name: "no key: " + bodyError.name,
			prepare: func(t *testing.T, fixture *legStatesFixture) {
				t.Helper()
				bindTestAppSec(fixture.b, oneSecondReadTimeoutAppsec(t, new(atomic.Int32)))
			},
			request: bodyError.request, wantStatus: bodyError.wantStatus, wantOn: bodyError.wantValue, wantOff: bodyError.wantValue,
		})
	}
	for _, testCase := range cases {
		testCase.legs = Subscriptions{AppSec: true}
		runLegStatesCase(t, testCase)
	}
}

// TestLegStates_modsec covers the ModSec scenarios of "Leg values in the verdict header".
func TestLegStates_modsec(t *testing.T) {
	modsecAction := func(action string) func(*configuration.Config) {
		return func(cfg *configuration.Config) {
			cfg.BouncerModsecFailureAction = action
			cfg.BouncerModsecBackOffAction = action
		}
	}
	noClient := func(_ *testing.T, fixture *legStatesFixture) {
		bindTestModSec(fixture.b, nil)
		fixture.b.modsecLeg.subscribed = true
	}
	backingOff := func(t *testing.T, fixture *legStatesFixture) {
		t.Helper()
		client, _ := trippedModSec(t)
		bindTestModSec(fixture.b, client)
	}
	const forbidden = http.StatusForbidden
	cases := []legStatesCase{
		{name: "ok: 200", wantOn: "a=pass,modsec=ok"},
		{name: "ok: 204", prepare: modsecVerdict(http.StatusNoContent), wantOn: "a=pass,modsec=ok"},
		{name: "blocked: 302", prepare: modsecVerdict(http.StatusFound), wantStatus: http.StatusFound, wantOn: "a=ban,r=modsec,modsec=blocked", wantOff: "a=ban,r=modsec"},
		{name: "blocked: 403", prepare: modsecVerdict(forbidden), wantStatus: forbidden, wantOn: "a=ban,r=modsec,modsec=blocked", wantOff: "a=ban,r=modsec"},
		{name: "failure: no client, passthrough", prepare: noClient, wantOn: "a=pass,modsec=failure"},
		{name: "failure: no client, ban", change: modsecAction(configuration.FailureActionBan), prepare: noClient, wantStatus: forbidden, wantOn: "a=ban,r=modsec-failure,modsec=failure", wantOff: "a=ban,r=modsec-failure"},
		{name: "failure: 5xx, passthrough", prepare: bindFailingModsec, wantOn: "a=pass,modsec=failure"},
		{name: "failure: 5xx, ban", change: modsecAction(configuration.FailureActionBan), prepare: bindFailingModsec, wantStatus: forbidden, wantOn: "a=ban,r=modsec-failure,modsec=failure", wantOff: "a=ban,r=modsec-failure"},
		{name: "backoff: passthrough", prepare: backingOff, wantOn: "a=pass,modsec=backoff"},
		{name: "backoff: ban", change: modsecAction(configuration.FailureActionBan), prepare: backingOff, wantStatus: forbidden, wantOn: "a=ban,r=modsec-backoff,modsec=backoff", wantOff: "a=ban,r=modsec-backoff"},
		{name: "bypass: rule", rules: matchAllRule("no-modsec", httprule.ActionBypassModsec), wantOn: "a=pass,rules=no-modsec,modsec=bypass"},
		{name: "bypass: rule wins over a missing connection", rules: matchAllRule("no-modsec", httprule.ActionBypassModsec), prepare: noClient, wantOn: "a=pass,rules=no-modsec,modsec=bypass"},
		{name: "no key: 413", request: overLimitBodyRequest, wantStatus: http.StatusRequestEntityTooLarge, wantOn: "a=error,r=body-too-large"},
	}
	for _, bodyError := range clientBodyErrorCases() {
		cases = append(cases, legStatesCase{
			name: "no key: " + bodyError.name,
			prepare: func(t *testing.T, fixture *legStatesFixture) {
				t.Helper()
				bindTestModSec(fixture.b, oneSecondReadTimeoutModsec(t, new(atomic.Int32)))
			},
			request: bodyError.request, wantStatus: bodyError.wantStatus, wantOn: bodyError.wantValue, wantOff: bodyError.wantValue,
		})
	}
	for _, testCase := range cases {
		testCase.legs = Subscriptions{ModSec: true}
		runLegStatesCase(t, testCase)
	}
}
