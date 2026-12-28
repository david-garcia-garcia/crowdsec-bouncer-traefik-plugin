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
const allLegsOK = ",l=ok,rl=ok,as=ok,ms=ok"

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
		{name: "All healthy, allowed", wantOn: "a=pass,l=ok,rl=ok,as=ok,ms=ok"},
		{
			name: "AppSec backing off, ModSec down, both passthrough",
			prepare: func(t *testing.T, fixture *legStatesFixture) {
				t.Helper()
				client, _ := trippedAppSec(t)
				bindTestAppSec(fixture.b, client)
				bindFailingModsec(t, fixture)
			},
			wantOn: "a=pass,l=ok,rl=ok,as=backoff,ms=failure,ms-r=status-503",
		},
		{
			name: "AppSec down (passthrough), ModSec blocks",
			prepare: func(t *testing.T, fixture *legStatesFixture) {
				t.Helper()
				bindUnreachableAppsec(t, fixture)
				modsecVerdict(http.StatusForbidden)(t, fixture)
			},
			wantStatus: http.StatusForbidden,
			wantOn:     "a=ban,r=modsec,l=ok,rl=ok,as=failure,as-r=unreachable,ms=blocked",
			wantOff:    "a=ban,r=modsec",
		},
		{
			name:       "ModSec down, failure action ban",
			change:     func(cfg *configuration.Config) { cfg.BouncerModsecFailureAction = configuration.FailureActionBan },
			prepare:    bindFailingModsec,
			wantStatus: http.StatusForbidden,
			wantOn:     "a=ban,r=modsec-failure,l=ok,rl=ok,as=ok,ms=failure,ms-r=status-503",
			wantOff:    "a=ban,r=modsec-failure",
		},
		{
			name:   "Rule skips AppSec",
			rules:  matchAllRule("no-appsec", httprule.ActionBypassAppsec),
			wantOn: "a=pass,rules=no-appsec,l=ok,rl=ok,as=bypass,ms=ok",
		},
		{
			name: "Two rules match, in list order",
			rules: append(matchAllRule("no-appsec", httprule.ActionBypassAppsec),
				matchAllRule("health", httprule.ActionBypassRateLimit)...),
			wantOn: "a=pass,rules=no-appsec:health,l=ok,rl=bypass,as=bypass,ms=ok",
		},
		{
			name:   "Rule name that is not a token",
			rules:  matchAllRule("no waf, \"api\"", httprule.ActionBypassAppsec),
			wantOn: `a=pass,rules="no waf, \"api\"",l=ok,rl=ok,as=bypass,ms=ok`,
		},
		{
			name:   "Rule name with no character the header can hold",
			rules:  matchAllRule("ñ", httprule.ActionBypassAppsec),
			wantOn: "a=pass,rules=unknown,l=ok,rl=ok,as=bypass,ms=ok",
		},
		{
			name:       "LAPI bans",
			prepare:    seedDecision(decisionscope.BannedValue, "CAPI"),
			wantStatus: http.StatusForbidden,
			wantOn:     "a=ban,r=lapi,o=CAPI,l=blocked",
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
		{name: "ok: stream miss", wantOn: "a=pass,l=ok,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{name: "ok: live miss", prepare: live(configuration.LiveMode, liveDecisions("null")), wantOn: "a=pass,l=ok,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{name: "ok: none miss", prepare: live(configuration.NoneMode, liveDecisions("null")), wantOn: "a=pass,l=ok,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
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
			wantOn: "a=pass,l=ok,rl=unsubscribed,as=unsubscribed,ms=unsubscribed",
		},
		{
			name: "ok: decision remapped to pass",
			change: func(cfg *configuration.Config) {
				cfg.BouncerOriginBasedDecisionRemap = map[string]map[string]string{"CAPI": {"ban": "pass"}}
			},
			prepare: seedDecision(decisionscope.BannedValue, "CAPI"),
			wantOn:  "a=pass,l=ok,rl=unsubscribed,as=unsubscribed,ms=unsubscribed",
		},
		// LAPI has a decision.
		{name: "blocked: ban", prepare: seedDecision(decisionscope.BannedValue, "crowdsec"), wantStatus: forbidden, wantOn: "a=ban,r=lapi,o=crowdsec,l=blocked", wantOff: "a=ban,r=lapi,o=crowdsec"},
		{name: "blocked: ban while the stream is unhealthy", prepare: func(t *testing.T, fixture *legStatesFixture) {
			t.Helper()
			unhealthy(t, fixture)
			seedDecision(decisionscope.BannedValue, "crowdsec")(t, fixture)
		}, wantStatus: forbidden, wantOn: "a=ban,r=lapi,o=crowdsec,l=blocked", wantOff: "a=ban,r=lapi,o=crowdsec"},
		{name: "blocked: captcha", captcha: true, prepare: seedDecision(decisionscope.CaptchaValue, "cscli"), wantStatus: http.StatusOK, wantOn: "a=captcha,r=lapi,o=cscli,l=blocked", wantOff: "a=captcha,r=lapi,o=cscli"},
		{name: "blocked: captcha let through by a cleared gate", captcha: true, prepare: seedDecision(decisionscope.CaptchaValue, "cscli"), request: clearedGateRequest, wantOn: "a=pass,l=blocked,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{name: "blocked: captcha let through by bypassCaptcha", captcha: true, rules: matchAllRule("api", httprule.ActionBypassCaptcha), prepare: seedDecision(decisionscope.CaptchaValue, "cscli"), wantOn: "a=pass,rules=api,l=blocked,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{name: "blocked: live decision while another query fails", change: countryScope, request: countryRequest, prepare: live(configuration.LiveMode, liveDecisions(liveBanDecision)), wantStatus: forbidden, wantOn: "a=ban,r=lapi,o=cscli,l=blocked", wantOff: "a=ban,r=lapi,o=cscli"},
		// LAPI gives no verdict, whatever the action.
		{name: "failure: no client, passthrough", change: lapiAction(configuration.FailureActionPassthrough), prepare: noClient, wantOn: "a=pass,l=failure,l-r=no-connection,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{name: "failure: no client, ban", prepare: noClient, wantStatus: forbidden, wantOn: "a=ban,r=lapi-failure,l=failure,l-r=no-connection", wantOff: "a=ban,r=lapi-failure"},
		{name: "failure: lookup error, passthrough", change: lapiAction(configuration.FailureActionPassthrough), prepare: live(configuration.NoneMode, down), wantOn: "a=pass,l=failure,l-r=status-500,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{name: "failure: lookup error, ban", prepare: live(configuration.LiveMode, down), wantStatus: forbidden, wantOn: "a=ban,r=lapi-failure,l=failure,l-r=status-500", wantOff: "a=ban,r=lapi-failure"},
		{name: "failure: LAPI hangs up", change: lapiAction(configuration.FailureActionPassthrough), prepare: live(configuration.NoneMode, func(http.ResponseWriter, *http.Request) {
			panic(http.ErrAbortHandler)
		}), wantOn: "a=pass,l=failure,l-r=unreachable,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{name: "failure: LAPI rejects the key", change: lapiAction(configuration.FailureActionPassthrough), prepare: live(configuration.NoneMode, func(rw http.ResponseWriter, _ *http.Request) {
			rw.WriteHeader(http.StatusForbidden)
		}), wantOn: "a=pass,l=failure,l-r=status-403,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{name: "failure: LAPI answers no JSON", change: lapiAction(configuration.FailureActionPassthrough), prepare: live(configuration.NoneMode, liveDecisions("<html>")), wantOn: "a=pass,l=failure,l-r=bad-response,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{name: "failure: LAPI hangs up in its answer", change: lapiAction(configuration.FailureActionPassthrough), prepare: live(configuration.NoneMode, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Length", "100")
			_, _ = rw.Write([]byte("["))
		}), wantOn: "a=pass,l=failure,l-r=bad-response,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{name: "failure: scope query error, passthrough", change: func(cfg *configuration.Config) {
			countryScope(cfg)
			lapiAction(configuration.FailureActionPassthrough)(cfg)
		}, request: countryRequest, prepare: live(configuration.LiveMode, liveDecisions("null")), wantOn: "a=pass,l=failure,l-r=status-500,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{name: "failure: Redis read error, passthrough", change: lapiAction(configuration.FailureActionPassthrough), prepare: redisDown, wantOn: "a=pass,l=failure,l-r=redis-fail,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{name: "failure: Redis read error, ban", prepare: redisDown, wantStatus: forbidden, wantOn: "a=ban,r=cache-fail,l=failure,l-r=redis-fail", wantOff: "a=ban,r=cache-fail"},
		{name: "failure: unhealthy stream, passthrough", change: lapiAction(configuration.FailureActionPassthrough), prepare: unhealthy, wantOn: "a=pass,l=failure,l-r=stream-unhealthy,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{name: "failure: unhealthy stream, ban", prepare: unhealthy, wantStatus: forbidden, wantOn: "a=ban,r=stream-unhealthy,l=failure,l-r=stream-unhealthy", wantOff: "a=ban,r=stream-unhealthy"},
		{name: "failure: captcha action let through by a cleared gate", captcha: true, change: lapiAction(configuration.FailureActionCaptcha), prepare: unhealthy, request: clearedGateRequest, wantOn: "a=pass,l=failure,l-r=stream-unhealthy,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{
			name: "failure: miss before the first stream load, and the request passes",
			prepare: func(_ *testing.T, fixture *legStatesFixture) {
				client, _ := lapi.NewTestClient(logger.New("ERROR"))
				client.SetStreamHealthyForTest(true)
				bindTestLAPI(fixture.b, client)
			},
			wantOn: "a=pass,l=failure,l-r=stream-not-loaded,rl=unsubscribed,as=unsubscribed,ms=unsubscribed",
		},
		// A gate skips the leg.
		{name: "backoff: passthrough", change: lapiAction(configuration.FailureActionPassthrough), prepare: backingOff, wantOn: "a=pass,l=backoff,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{name: "backoff: ban", prepare: backingOff, wantStatus: forbidden, wantOn: "a=ban,r=lapi-backoff,l=backoff", wantOff: "a=ban,r=lapi-backoff"},
		// Legs skipped on purpose.
		{name: "bypass: rule", rules: matchAllRule("no-lapi", httprule.ActionBypassLapi), prepare: seedDecision(decisionscope.BannedValue, "crowdsec"), wantOn: "a=pass,rules=no-lapi,l=bypass,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
		{name: "bypass: rule wins over a missing connection", rules: matchAllRule("no-lapi", httprule.ActionBypassLapi), prepare: noClient, wantOn: "a=pass,rules=no-lapi,l=bypass,rl=unsubscribed,as=unsubscribed,ms=unsubscribed"},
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
		{name: "ok: under the limit", wantOn: "a=pass,l=unsubscribed,rl=ok,as=unsubscribed,ms=unsubscribed"},
		{name: "ok: no matching bucket", change: buckets(loginBucket), wantOn: "a=pass,l=unsubscribed,rl=ok,as=unsubscribed,ms=unsubscribed"},
		{name: "ok: log bucket over its limit", change: buckets(logBucket), prepare: oneRequestBefore, wantOn: "a=pass,l=unsubscribed,rl=ok,as=unsubscribed,ms=unsubscribed"},
		{name: "ok: buffered window without Redis", prepare: bindBufferedRateLimitWithoutRedis, wantOn: "a=pass,l=unsubscribed,rl=ok,as=unsubscribed,ms=unsubscribed"},
		{name: "blocked: ratelimit bucket", change: buckets(loginBucket), prepare: oneRequestBefore, request: targetRequest(http.MethodGet, "/login"), wantStatus: tooMany, wantOn: "a=ban,r=ratelimit,b=login,l=unsubscribed,rl=blocked", wantOff: "a=ban,r=ratelimit,b=login"},
		{name: "blocked: captcha bucket", captcha: true, change: buckets(perIPSoftTestCaptchaBucket(1)), prepare: oneRequestBefore, wantStatus: http.StatusOK, wantOn: "a=captcha,r=ratelimit,b=per-ip-soft,l=unsubscribed,rl=blocked", wantOff: "a=captcha,r=ratelimit,b=per-ip-soft"},
		{name: "blocked: captcha bucket without a captcha", change: buckets(perIPSoftTestCaptchaBucket(1)), prepare: oneRequestBefore, wantStatus: tooMany, wantOn: "a=ban,r=ratelimit,b=per-ip-soft,l=unsubscribed,rl=blocked", wantOff: "a=ban,r=ratelimit,b=per-ip-soft"},
		{name: "failure: counter error, passthrough", change: rateLimitAction(configuration.FailureActionPassthrough), prepare: counterError(errors.New("redis down")), wantOn: "a=pass,l=unsubscribed,rl=failure,rl-r=redis-fail,as=unsubscribed,ms=unsubscribed"},
		{name: "failure: counter error, ban", change: rateLimitAction(configuration.FailureActionBan), prepare: counterError(errors.New("redis down")), wantStatus: http.StatusForbidden, wantOn: "a=ban,r=ratelimit-failure,l=unsubscribed,rl=failure,rl-r=redis-fail", wantOff: "a=ban,r=ratelimit-failure"},
		{
			name: "failure: missing owner",
			prepare: func(_ *testing.T, fixture *legStatesFixture) {
				fixture.b.ReceiveRateLimit(reclaim.Published{Value: (*ratelimit.Client)(nil)})
			},
			wantOn: "a=pass,l=unsubscribed,rl=failure,rl-r=no-connection,as=unsubscribed,ms=unsubscribed",
		},
		{name: "backoff: passthrough", change: rateLimitAction(configuration.FailureActionPassthrough), prepare: counterError(ratelimit.ErrGateSkip), wantOn: "a=pass,l=unsubscribed,rl=backoff,as=unsubscribed,ms=unsubscribed"},
		{name: "backoff: ban", change: rateLimitAction(configuration.FailureActionBan), prepare: counterError(ratelimit.ErrGateSkip), wantStatus: http.StatusForbidden, wantOn: "a=ban,r=ratelimit-backoff,l=unsubscribed,rl=backoff", wantOff: "a=ban,r=ratelimit-backoff"},
		{name: "bypass: rule", rules: matchAllRule("no-rate-limit", httprule.ActionBypassRateLimit), wantOn: "a=pass,rules=no-rate-limit,l=unsubscribed,rl=bypass,as=unsubscribed,ms=unsubscribed"},
		{name: "bypass: widget asset", captcha: true, request: targetRequest(http.MethodGet, testCaptchaWidgetAsset), wantOn: "a=pass,l=unsubscribed,rl=bypass,as=unsubscribed,ms=unsubscribed"},
		{name: "bypass: challenge-form POST", captcha: true, change: buckets(perIPSoftTestCaptchaBucket(1)), request: captchaFormRequest(false), wantStatus: http.StatusFound, wantOn: "a=captcha,r=solved,l=unsubscribed,rl=bypass", wantOff: "a=captcha,r=solved"},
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
				wantOn:     "a=error,r=client-disconnected,l=ok",
				wantOff:    "a=error,r=client-disconnected",
			})
		}
	}
	runLegStatesCase(t, legStatesCase{name: "unsubscribed: router without the rate limit", legs: Subscriptions{LAPI: true, AppSec: true}, wantOn: "a=pass,l=ok,rl=unsubscribed,as=ok,ms=unsubscribed"})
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

// cutAppsecAnswer makes the AppSec listener hang up in the middle of its answer.
func cutAppsecAnswer(t *testing.T, fixture *legStatesFixture) {
	t.Helper()
	fixture.bindAppsec(t, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Length", "100")
		_, _ = rw.Write([]byte("{"))
	})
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
		{name: "ok: 200", wantOn: "a=pass,l=unsubscribed,rl=unsubscribed,as=ok,ms=unsubscribed"},
		{name: "ok: 200 with no action", prepare: appsecVerdict(http.StatusOK, `{}`), wantOn: "a=pass,l=unsubscribed,rl=unsubscribed,as=ok,ms=unsubscribed"},
		{name: "ok: 200 that is not JSON", prepare: appsecVerdict(http.StatusOK, `hello`), wantOn: "a=pass,l=unsubscribed,rl=unsubscribed,as=ok,ms=unsubscribed"},
		{name: "ok: oversized 200", prepare: appsecVerdict(http.StatusOK, strings.Repeat("x", 1<<20+1)), wantOn: "a=pass,l=unsubscribed,rl=unsubscribed,as=ok,ms=unsubscribed"},
		{name: "blocked: ban", prepare: appsecVerdict(forbidden, `{"action":"ban","http_status":403}`), wantStatus: forbidden, wantOn: "a=ban,r=appsec,l=unsubscribed,rl=unsubscribed,as=blocked", wantOff: "a=ban,r=appsec"},
		{name: "blocked: captcha", captcha: true, prepare: appsecVerdict(forbidden, appsecCaptchaEnvelope), wantStatus: http.StatusOK, wantOn: "a=captcha,r=appsec,l=unsubscribed,rl=unsubscribed,as=blocked", wantOff: "a=captcha,r=appsec"},
		{name: "blocked: challenge", prepare: appsecVerdict(forbidden, `{"action":"challenge",`+page), wantStatus: forbidden, wantOn: "a=captcha,r=challenge,l=unsubscribed,rl=unsubscribed,as=blocked", wantOff: "a=captcha,r=challenge"},
		{name: "blocked: unknown action", prepare: appsecVerdict(forbidden, `{"action":"tarpit",`+page), wantStatus: forbidden, wantOn: "a=tarpit,r=appsec,l=unsubscribed,rl=unsubscribed,as=blocked", wantOff: "a=tarpit,r=appsec"},
		{name: "blocked: unknown action with no page", prepare: appsecVerdict(forbidden, `{"action":"tarpit"}`), wantStatus: forbidden, wantOn: "a=ban,r=appsec-action-empty,l=unsubscribed,rl=unsubscribed,as=blocked", wantOff: "a=ban,r=appsec-action-empty"},
		{name: "backoff: passthrough", prepare: backingOff, wantOn: "a=pass,l=unsubscribed,rl=unsubscribed,as=backoff,ms=unsubscribed"},
		{name: "backoff: ban", change: appsecAction(configuration.FailureActionBan), prepare: backingOff, wantStatus: forbidden, wantOn: "a=ban,r=appsec-backoff,l=unsubscribed,rl=unsubscribed,as=backoff", wantOff: "a=ban,r=appsec-backoff"},
		{name: "backoff: captcha let through by a cleared gate", captcha: true, change: appsecAction(configuration.FailureActionCaptcha), prepare: backingOff, request: clearedGateRequest, wantOn: "a=pass,l=unsubscribed,rl=unsubscribed,as=backoff,ms=unsubscribed"},
		{name: "failure: captcha", captcha: true, change: appsecAction(configuration.FailureActionCaptcha), prepare: bindUnreachableAppsec, wantStatus: http.StatusOK, wantOn: "a=captcha,r=appsec-failure,l=unsubscribed,rl=unsubscribed,as=failure,as-r=unreachable", wantOff: "a=captcha,r=appsec-failure"},
		{name: "bypass: rule", rules: matchAllRule("no-appsec", httprule.ActionBypassAppsec), wantOn: "a=pass,rules=no-appsec,l=unsubscribed,rl=unsubscribed,as=bypass,ms=unsubscribed"},
		{name: "bypass: rule wins over a missing connection", rules: matchAllRule("no-appsec", httprule.ActionBypassAppsec), prepare: noClient, wantOn: "a=pass,rules=no-appsec,l=unsubscribed,rl=unsubscribed,as=bypass,ms=unsubscribed"},
		// A captcha action rule: AppSec runs first and keeps its own state.
		{name: "captcha rule: ok", captcha: true, rules: captchaRule, wantStatus: http.StatusOK, wantOn: "a=captcha,r=rules,rules=gate,l=unsubscribed,rl=unsubscribed,as=ok", wantOff: "a=captcha,r=rules"},
		{name: "captcha rule: blocked by a captcha verdict", captcha: true, rules: captchaRule, prepare: appsecVerdict(forbidden, appsecCaptchaEnvelope), wantStatus: http.StatusOK, wantOn: "a=captcha,r=rules,rules=gate,l=unsubscribed,rl=unsubscribed,as=blocked", wantOff: "a=captcha,r=rules"},
		{name: "captcha rule: failure", captcha: true, rules: captchaRule, prepare: bindUnreachableAppsec, wantStatus: http.StatusOK, wantOn: "a=captcha,r=rules,rules=gate,l=unsubscribed,rl=unsubscribed,as=failure,as-r=unreachable", wantOff: "a=captcha,r=rules"},
		{name: "captcha rule: backoff", captcha: true, rules: captchaRule, prepare: backingOff, wantStatus: http.StatusOK, wantOn: "a=captcha,r=rules,rules=gate,l=unsubscribed,rl=unsubscribed,as=backoff", wantOff: "a=captcha,r=rules"},
		{name: "captcha rule: bypass", captcha: true, rules: matchAllRule("gate", httprule.ActionCaptcha, httprule.ActionBypassAppsec), wantStatus: http.StatusOK, wantOn: "a=captcha,r=rules,rules=gate,l=unsubscribed,rl=unsubscribed,as=bypass", wantOff: "a=captcha,r=rules"},
	}
	// AppSec gives no verdict: passthrough and ban for each cause.
	for cause, prepare := range map[string]func(*testing.T, *legStatesFixture){
		"no-connection": noClient,
		"unreachable":   bindUnreachableAppsec,
		"status-401":    appsecVerdict(http.StatusUnauthorized, ""),
		"status-500":    appsecVerdict(http.StatusInternalServerError, ""),
		"status-418":    appsecVerdict(http.StatusTeapot, ""),
		"bad-response":  cutAppsecAnswer,
	} {
		cases = append(cases,
			legStatesCase{name: "failure: " + cause + ", passthrough", prepare: prepare, wantOn: "a=pass,l=unsubscribed,rl=unsubscribed,as=failure,as-r=" + cause + ",ms=unsubscribed"},
			legStatesCase{name: "failure: " + cause + ", ban", change: appsecAction(configuration.FailureActionBan), prepare: prepare, wantStatus: forbidden, wantOn: "a=ban,r=appsec-failure,l=unsubscribed,rl=unsubscribed,as=failure,as-r=" + cause, wantOff: "a=ban,r=appsec-failure"})
	}
	// A 403 with no readable action is a ban with either failure action.
	for _, action := range []string{configuration.FailureActionPassthrough, configuration.FailureActionBan} {
		cases = append(cases, legStatesCase{name: "failure: 403 with no action, " + action, change: appsecAction(action), prepare: appsecVerdict(forbidden, ""), wantStatus: forbidden, wantOn: "a=ban,r=appsec-failure,l=unsubscribed,rl=unsubscribed,as=failure,as-r=bad-response", wantOff: "a=ban,r=appsec-failure"})
	}
	for _, bodyError := range clientBodyErrorCases() {
		cases = append(cases, legStatesCase{
			name: "no key: " + bodyError.name,
			prepare: func(t *testing.T, fixture *legStatesFixture) {
				t.Helper()
				bindTestAppSec(fixture.b, oneSecondReadTimeoutAppsec(t, new(atomic.Int32)))
			},
			request: bodyError.request, wantStatus: bodyError.wantStatus, wantOn: bodyError.wantValue + ",l=unsubscribed,rl=unsubscribed", wantOff: bodyError.wantValue,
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
		{name: "ok: 200", wantOn: "a=pass,l=unsubscribed,rl=unsubscribed,as=unsubscribed,ms=ok"},
		{name: "ok: 204", prepare: modsecVerdict(http.StatusNoContent), wantOn: "a=pass,l=unsubscribed,rl=unsubscribed,as=unsubscribed,ms=ok"},
		{name: "blocked: 302", prepare: modsecVerdict(http.StatusFound), wantStatus: http.StatusFound, wantOn: "a=ban,r=modsec,l=unsubscribed,rl=unsubscribed,as=unsubscribed,ms=blocked", wantOff: "a=ban,r=modsec"},
		{name: "blocked: 403", prepare: modsecVerdict(forbidden), wantStatus: forbidden, wantOn: "a=ban,r=modsec,l=unsubscribed,rl=unsubscribed,as=unsubscribed,ms=blocked", wantOff: "a=ban,r=modsec"},
		{name: "failure: no client, passthrough", prepare: noClient, wantOn: "a=pass,l=unsubscribed,rl=unsubscribed,as=unsubscribed,ms=failure,ms-r=no-connection"},
		{name: "failure: no client, ban", change: modsecAction(configuration.FailureActionBan), prepare: noClient, wantStatus: forbidden, wantOn: "a=ban,r=modsec-failure,l=unsubscribed,rl=unsubscribed,as=unsubscribed,ms=failure,ms-r=no-connection", wantOff: "a=ban,r=modsec-failure"},
		{name: "failure: 5xx, passthrough", prepare: bindFailingModsec, wantOn: "a=pass,l=unsubscribed,rl=unsubscribed,as=unsubscribed,ms=failure,ms-r=status-503"},
		{name: "failure: 5xx, ban", change: modsecAction(configuration.FailureActionBan), prepare: bindFailingModsec, wantStatus: forbidden, wantOn: "a=ban,r=modsec-failure,l=unsubscribed,rl=unsubscribed,as=unsubscribed,ms=failure,ms-r=status-503", wantOff: "a=ban,r=modsec-failure"},
		{name: "failure: sidecar hangs up", prepare: func(t *testing.T, fixture *legStatesFixture) {
			t.Helper()
			fixture.bindModsec(t, func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
		}, wantOn: "a=pass,l=unsubscribed,rl=unsubscribed,as=unsubscribed,ms=failure,ms-r=unreachable"},
		{name: "backoff: passthrough", prepare: backingOff, wantOn: "a=pass,l=unsubscribed,rl=unsubscribed,as=unsubscribed,ms=backoff"},
		{name: "backoff: ban", change: modsecAction(configuration.FailureActionBan), prepare: backingOff, wantStatus: forbidden, wantOn: "a=ban,r=modsec-backoff,l=unsubscribed,rl=unsubscribed,as=unsubscribed,ms=backoff", wantOff: "a=ban,r=modsec-backoff"},
		{name: "bypass: rule", rules: matchAllRule("no-modsec", httprule.ActionBypassModsec), wantOn: "a=pass,rules=no-modsec,l=unsubscribed,rl=unsubscribed,as=unsubscribed,ms=bypass"},
		{name: "bypass: rule wins over a missing connection", rules: matchAllRule("no-modsec", httprule.ActionBypassModsec), prepare: noClient, wantOn: "a=pass,rules=no-modsec,l=unsubscribed,rl=unsubscribed,as=unsubscribed,ms=bypass"},
		{name: "no key: 413", request: overLimitBodyRequest, wantStatus: http.StatusRequestEntityTooLarge, wantOn: "a=error,r=body-too-large,l=unsubscribed,rl=unsubscribed,as=unsubscribed"},
	}
	for _, bodyError := range clientBodyErrorCases() {
		cases = append(cases, legStatesCase{
			name: "no key: " + bodyError.name,
			prepare: func(t *testing.T, fixture *legStatesFixture) {
				t.Helper()
				bindTestModSec(fixture.b, oneSecondReadTimeoutModsec(t, new(atomic.Int32)))
			},
			request: bodyError.request, wantStatus: bodyError.wantStatus, wantOn: bodyError.wantValue + ",l=unsubscribed,rl=unsubscribed,as=unsubscribed", wantOff: bodyError.wantValue,
		})
	}
	for _, testCase := range cases {
		testCase.legs = Subscriptions{ModSec: true}
		runLegStatesCase(t, testCase)
	}
}
