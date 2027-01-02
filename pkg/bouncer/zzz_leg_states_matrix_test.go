package bouncer

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"text/template"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/admission"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/captcha"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionscope"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/modsecurity"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ratelimit"
)

// matrixLegs are the names of the legs, in the order they run, and matrixKeys their keys in the verdict header.
var matrixLegs = [4]string{"lapi", "ratelimit", "appsec", "modsec"} //nolint:gochecknoglobals // test table

var matrixKeys = [4]string{"l", "rl", "as", "ms"} //nolint:gochecknoglobals // test table

// matrixBypassRules is the action rule that skips each leg of matrixLegs.
var matrixBypassRules = [4]string{ //nolint:gochecknoglobals // test table
	httprule.ActionBypassLapi, httprule.ActionBypassRateLimit, httprule.ActionBypassAppsec, httprule.ActionBypassModsec,
}

// matrixLeg is the condition of one leg: its state, and the action of the router when it is failure or backoff.
// An empty state means that the router does not use the leg.
type matrixLeg struct {
	state  string
	action string
}

// String names the condition in a subtest.
func (leg matrixLeg) String() string {
	if leg.state == "" {
		return "unused"
	}
	return strings.TrimSuffix(leg.state+"/"+leg.action, "/")
}

// matrixPassing are the conditions that let the request go on to the next leg.
func matrixPassing() []matrixLeg {
	return []matrixLeg{
		{}, {state: "ok"}, {state: "bypass"},
		{state: "fail", action: configuration.FailureActionPassthrough},
		{state: "backoff", action: configuration.FailureActionPassthrough},
	}
}

// matrixAnswering are the conditions in which the leg answers the request.
func matrixAnswering() []matrixLeg {
	return []matrixLeg{
		{state: "block"},
		{state: "fail", action: configuration.FailureActionBan},
		{state: "fail", action: configuration.FailureActionCaptcha},
		{state: "backoff", action: configuration.FailureActionBan},
		{state: "backoff", action: configuration.FailureActionCaptcha},
	}
}

// fixedTestCounter is a ratelimit.Counter with one answer.
type fixedTestCounter struct {
	allowed bool
	err     error
}

// Take gives the answer.
func (c fixedTestCounter) Take(context.Context, string, ratelimit.Limit) (ratelimit.Status, error) {
	return ratelimit.Status{Allowed: c.allowed}, c.err
}

// matrixBackends has one client per leg and state. The routers of the matrix share them, as the routers of
// one Traefik do.
type matrixBackends struct {
	lapi          map[string]*lapi.Client
	appsec        map[string]*appsec.Client
	modsec        map[string]*modsecurity.Client
	captcha       *captcha.Client
	captchaCookie string
}

// newMatrixBackends starts the backends. A failure is a connection that is not there (a nil client), because
// repeated calls to a shared backend that fails would trip its gate. The gates stay tripped for an hour.
func newMatrixBackends(t *testing.T) *matrixBackends {
	t.Helper()
	const hour = 3600
	backends := &matrixBackends{captcha: testSiteverifyCaptchaClient(t)}
	backends.captchaCookie = solveTestGateCookie(t, backends.captcha)

	healthyLapi, healthyStore := lapi.NewTestClient(logger.New("ERROR"))
	banningLapi, banningStore := lapi.NewTestClient(logger.New("ERROR"))
	for _, client := range []*lapi.Client{healthyLapi, banningLapi} {
		client.SetStreamHealthyForTest(true)
		client.SetCrowdsecModeForTest(configuration.StreamMode)
	}
	healthyStore.MarkStreamReady()
	banningStore.MarkStreamReady()
	lapi.SeedLiveSnapshotForTest(banningStore, testCaptchaRemoteIP, decisionscope.BannedValue, "crowdsec", hour)
	skippedLapi, _ := trippedLiveLAPI(t)
	backends.lapi = map[string]*lapi.Client{"ok": healthyLapi, "block": banningLapi, "backoff": skippedLapi}

	appsecClient := func(status int, body string) *appsec.Client {
		server := httptest.NewServer(appsecAnswers(status, body))
		t.Cleanup(server.Close)
		serverURL, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		cfg := configuration.New()
		cfg.AppsecEnabled = true
		cfg.AppsecHost = serverURL.Host
		cfg.AppsecScheme = "http"
		cfg.AppsecUnhealthyBackOffPeriodSecs = hour
		client, err := appsec.New(cfg, logger.New("ERROR"), "test", "n", "k")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		return client
	}
	backends.appsec = map[string]*appsec.Client{
		"ok":      appsecClient(http.StatusOK, `{"action":"allow"}`),
		"block":   appsecClient(http.StatusForbidden, `{"action":"ban","http_status":403}`),
		"backoff": appsecClient(http.StatusInternalServerError, ""),
	}
	answer := func(status int) http.HandlerFunc {
		return func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(status) }
	}
	backends.modsec = map[string]*modsecurity.Client{
		"ok":      modsecWithSidecar(t, answer(http.StatusOK), 0),
		"block":   modsecWithSidecar(t, answer(http.StatusForbidden), 0),
		"backoff": modsecWithSidecar(t, answer(http.StatusServiceUnavailable), hour),
	}
	for range admission.TripFailures {
		req := clientrequest.New(legStatesRequest(http.MethodGet, "/"), testCaptchaRemoteIP, nil)
		_, _ = backends.appsec["backoff"].Query(req, appsec.Policy{FailureAction: configuration.FailureActionBan}, nil)
		_, _ = backends.modsec["backoff"].Inspect(req, nil)
	}
	return backends
}

// matrixRouter is what a case adds to the conditions of the legs.
type matrixRouter struct {
	withCaptcha bool
	observeOnly bool
	rules       []httprule.ActionRule
}

// serve builds a router with the four conditions and sends it one GET, with cookie as the captcha gate cookie
// when it is not empty. It returns the answer and the verdict header values.
func (backends *matrixBackends) serve(t *testing.T, mode legStatesMode, legs [4]matrixLeg, router matrixRouter, cookie string) (int, []string) {
	t.Helper()
	cfg := configuration.New()
	cfg.BouncerEnabled = true
	cfg.BouncerRemediationHeadersCustomName = mode.headerName
	cfg.BouncerObserveOnly = router.observeOnly
	cfg.RateLimitEnabled = true
	cfg.RateLimitBuckets = []ratelimit.BucketRule{perIPTestBucket("login", 1)}
	for i, leg := range legs {
		if leg.state == "bypass" {
			cfg.BouncerActionRules = append(cfg.BouncerActionRules, matchAllRule("no-"+matrixLegs[i], matrixBypassRules[i])...)
		}
	}
	cfg.BouncerActionRules = append(cfg.BouncerActionRules, router.rules...)
	// The action of the other gateway condition is one that would show in the header if the router mixed them up.
	actions := func(leg matrixLeg) (failure, backoff string) {
		other := configuration.FailureActionBan
		if leg.action == other {
			other = configuration.FailureActionPassthrough
		}
		if leg.state == "backoff" {
			return other, leg.action
		}
		return leg.action, other
	}
	cfg.BouncerLapiFailureAction, cfg.BouncerLapiBackOffAction = actions(legs[0])
	cfg.RateLimitFailureAction, cfg.RateLimitBackOffAction = actions(legs[1])
	cfg.BouncerAppsecFailureAction, cfg.BouncerAppsecBackOffAction = actions(legs[2])
	cfg.BouncerModsecFailureAction, cfg.BouncerModsecBackOffAction = actions(legs[3])

	var passed []string
	reached := false
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		reached = true
		passed = rw.Header().Values(legStatesHeader)
	})
	used := Subscriptions{LAPI: legs[0].state != "", RateLimit: legs[1].state != "", AppSec: legs[2].state != "", ModSec: legs[3].state != "", Captcha: router.withCaptcha}
	b, err := New(next, "router", cfg, trustedIPCheckers(t, cfg), used, logger.New("OFF"))
	if err != nil {
		t.Fatal(err)
	}
	b.banTemplate = template.Must(template.New("ban").Parse("banned"))
	if used.LAPI {
		b.lapiLeg.bound.Store(backends.lapi[legs[0].state])
	}
	if used.RateLimit {
		counter := fixedTestCounter{allowed: legs[1].state != "block"}
		switch legs[1].state {
		case "fail":
			counter.err = errors.New("redis down")
		case "backoff":
			counter.err = ratelimit.ErrGateSkip
		}
		bindTestRateLimit(b, newTestRateLimitClient(t, cfg, counter))
	}
	if used.AppSec {
		b.appsecLeg.bound.Store(backends.appsec[legs[2].state])
	}
	if used.ModSec {
		b.modsecLeg.bound.Store(backends.modsec[legs[3].state])
	}
	if router.withCaptcha {
		bindTestCaptcha(b, backends.captcha)
	}

	req := legStatesRequest(http.MethodGet, "/")
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "crowdsec_captcha_gate", Value: cookie})
	}
	rw := httptest.NewRecorder()
	b.ServeHTTP(rw, req)
	if reached {
		return 0, passed
	}
	return rw.Code, rw.Header().Values(legStatesHeader)
}

// matrixReasonSuffix ends the reason of an answer by a failure or backoff action. The reasons keep their long names.
var matrixReasonSuffix = map[string]string{"fail": "-failure", "backoff": "-backoff"} //nolint:gochecknoglobals // test table

// matrixAnswer is the status and the verdict, without leg states, of a leg that answers under condition leg.
// It is written from the documentation (docs/how-to/verdict-in-access-logs.md), not from the code.
func matrixAnswer(position int, leg matrixLeg) (int, string) {
	name := matrixLegs[position]
	if leg.state == "block" {
		return [4]int{http.StatusForbidden, http.StatusTooManyRequests, http.StatusForbidden, http.StatusForbidden}[position],
			[4]string{"a=ban,r=lapi,o=crowdsec", "a=ban,r=ratelimit,b=login", "a=ban,r=appsec", "a=ban,r=modsec"}[position]
	}
	status := http.StatusForbidden
	if leg.action == configuration.FailureActionCaptcha {
		status = http.StatusOK
	}
	return status, "a=" + leg.action + ",r=" + name + matrixReasonSuffix[leg.state]
}

// matrixMembers is the rest of the value: the rules that skip a leg, whichever leg answers, then the state of
// each leg up to and including the last one that ran.
func matrixMembers(legs [4]matrixLeg, last int) string {
	var rules []string
	var members strings.Builder
	for i, leg := range legs {
		if leg.state == "bypass" {
			rules = append(rules, "no-"+matrixLegs[i])
		}
		if i <= last {
			if leg.state == "" {
				leg.state = "off"
			}
			members.WriteString("," + matrixKeys[i] + "=" + leg.state)
			// The matrix fails the rate limit with a counter error and the other legs with a missing connection.
			if leg.state == "fail" {
				members.WriteString("," + matrixKeys[i] + "-r=" + [4]string{"no-instance", "redis", "no-instance", "no-instance"}[i])
			}
		}
	}
	if len(rules) > 0 {
		return ",rules=" + strings.Join(rules, ":") + members.String()
	}
	return members.String()
}

// assertMatrixCase serves legs and checks the status and the exact header. With everything observed the same
// request reaches next with the same verdict, the state of the four legs, and m=observe.
func (backends *matrixBackends) assertMatrixCase(t *testing.T, legs [4]matrixLeg, wantStatus int, wantHeader string) {
	t.Helper()
	status, header := backends.serve(t, withHeaderName(), legs, matrixRouter{withCaptcha: true}, "")
	if status != wantStatus || len(header) != 1 || header[0] != wantHeader {
		t.Errorf("%v: status=%d header=%q want %d %q", legs, status, header, wantStatus, wantHeader)
	}
	wantObserved := "a=pass" + matrixMembers(legs, len(legs))
	if wantStatus != 0 {
		wantObserved = testVerdict(wantHeader) + matrixMembers(legs, len(legs)) + ",m=observe"
	}
	status, header = backends.serve(t, withHeaderName(), legs, matrixRouter{withCaptcha: true, observeOnly: true}, "")
	if status != 0 || len(header) != 1 || header[0] != wantObserved {
		t.Errorf("%v, observed: status=%d header=%q want next with %q", legs, status, header, wantObserved)
	}
}

// TestLegStates_matrix checks the exact header for every combination of what the four legs can do. A leg is
// unused, ok, bypass, or in failure or backoff with action passthrough, in any mix, until one of them answers:
// blocked, or failure or backoff with action ban or captcha. The legs after the one that answers would block,
// so a value that names them, or an answer that comes from them, fails.
func TestLegStates_matrix(t *testing.T) {
	backends := newMatrixBackends(t)
	cases := 0
	var visit func(t *testing.T, legs [4]matrixLeg, position int)
	visit = func(t *testing.T, legs [4]matrixLeg, position int) {
		t.Helper()
		if position == len(legs) {
			cases++
			backends.assertMatrixCase(t, legs, 0, "a=pass"+matrixMembers(legs, position))
			return
		}
		for _, leg := range matrixAnswering() {
			answered := legs
			answered[position] = leg
			for later := position + 1; later < len(legs); later++ {
				answered[later] = matrixLeg{state: "block"}
			}
			cases++
			status, verdict := matrixAnswer(position, leg)
			backends.assertMatrixCase(t, answered, status, verdict+matrixMembers(answered, position))
		}
		for _, leg := range matrixPassing() {
			legs[position] = leg
			visit(t, legs, position+1)
		}
	}
	visit(t, [4]matrixLeg{}, 0)
	// 5^4 ways to pass the four legs, and 5 answers after each of the 1+5+25+125 ways to reach a leg.
	if want := 625 + 5*156; cases != want {
		t.Fatalf("cases=%d want %d", cases, want)
	}
}

// TestLegStates_captchaActionMatrix checks what becomes of action captcha on each leg, for a failure and a
// backoff. The state of the leg stays the same, and only the verdict tells what the router did.
func TestLegStates_captchaActionMatrix(t *testing.T) {
	backends := newMatrixBackends(t)
	for position, name := range matrixLegs {
		for _, state := range []string{"fail", "backoff"} {
			legs := [4]matrixLeg{{state: "ok"}, {state: "ok"}, {state: "ok"}, {state: "ok"}}
			legs[position] = matrixLeg{state: state, action: configuration.FailureActionCaptcha}
			reached, all := matrixMembers(legs, position), matrixMembers(legs, len(legs))
			for _, testCase := range []struct {
				name       string
				router     matrixRouter
				cookie     string
				wantStatus int
				wantHeader string
			}{
				{"unsolved", matrixRouter{withCaptcha: true}, "", http.StatusOK, "a=captcha,r=" + name + matrixReasonSuffix[state] + reached},
				{"solved", matrixRouter{withCaptcha: true}, backends.captchaCookie, 0, "a=pass" + all},
				{"bypassCaptcha rule", matrixRouter{withCaptcha: true, rules: matchAllRule("api", httprule.ActionBypassCaptcha)}, "", 0, "a=pass,rules=api" + all},
				{"router without a captcha", matrixRouter{}, "", http.StatusForbidden, "a=ban,r=captcha-downgrade" + reached},
			} {
				t.Run(name+" "+state+", "+testCase.name, func(t *testing.T) {
					status, header := backends.serve(t, withHeaderName(), legs, testCase.router, testCase.cookie)
					if status != testCase.wantStatus || len(header) != 1 || header[0] != testCase.wantHeader {
						t.Errorf("status=%d header=%q want %d %q", status, header, testCase.wantStatus, testCase.wantHeader)
					}
				})
			}
		}
	}
}

// TestLegStates_rulesMatrix checks a ban rule, a captcha rule, and a trusted client over every condition that
// passes a leg, one leg at a time, next to the skip rule of that leg.
func TestLegStates_rulesMatrix(t *testing.T) {
	backends := newMatrixBackends(t)
	for position, name := range matrixLegs {
		for _, leg := range matrixPassing() {
			legs := [4]matrixLeg{{state: "ok"}, {state: "ok"}, {state: "ok"}, {state: "ok"}}
			legs[position] = leg
			skip := ""
			if leg.state == "bypass" {
				skip = "no-" + name + ":"
			}
			// members without its rules part: the captcha rule is appended to the names.
			members := func(last int) string {
				value := matrixMembers(legs, last)
				if skip != "" {
					value = strings.TrimPrefix(value, ",rules=no-"+name)
				}
				return value
			}
			for _, testCase := range []struct {
				name       string
				rules      []httprule.ActionRule
				cookie     string
				wantStatus int
				want       string
			}{
				{"ban rule", matchAllRule("deny", httprule.ActionBan), "", http.StatusForbidden, "a=ban,r=rules,rules=deny"},
				{"captcha rule, unsolved", matchAllRule("gate", httprule.ActionCaptcha), "", http.StatusOK, "a=captcha,r=rules,rules=" + skip + "gate" + members(2)},
				{"captcha rule, solved", matchAllRule("gate", httprule.ActionCaptcha), backends.captchaCookie, 0, "a=pass,rules=" + skip + "gate" + members(len(legs))},
			} {
				t.Run(name+" "+leg.String()+", "+testCase.name, func(t *testing.T) {
					status, header := backends.serve(t, withHeaderName(), legs, matrixRouter{withCaptcha: true, rules: testCase.rules}, testCase.cookie)
					if status != testCase.wantStatus || len(header) != 1 || header[0] != testCase.want {
						t.Errorf("status=%d header=%q want %d %q", status, header, testCase.wantStatus, testCase.want)
					}
				})
			}
		}
	}
}
