package bouncer

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"text/template"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionstore"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/httprule"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ratelimit"
)

// legStatesHeader is the verdict header name of every router in these tests.
const legStatesHeader = "X-Remediation"

// legStatesMode is how one case configures the verdict header.
type legStatesMode struct {
	name       string
	headerName string
	legStates  bool
}

// legStatesOn is the setting on, with a header name.
func legStatesOn() legStatesMode {
	return legStatesMode{name: "on", headerName: legStatesHeader, legStates: true}
}

// legStatesOff is the setting off, with a header name.
func legStatesOff() legStatesMode {
	return legStatesMode{name: "off", headerName: legStatesHeader}
}

// legStatesNoName is the setting on without a header name.
func legStatesNoName() legStatesMode {
	return legStatesMode{name: "on without a header name", legStates: true}
}

// legStatesCase is one request to one router. The zero value is a clean GET / to a router that uses the four
// legs, all healthy, with no captcha.
type legStatesCase struct {
	name    string
	legs    Subscriptions // legs the router uses; zero means the four legs
	captcha bool          // subscribe to a usable captcha whose provider accepts every token
	change  func(cfg *configuration.Config)
	rules   []httprule.ActionRule
	prepare func(t *testing.T, fixture *legStatesFixture)
	request func(t *testing.T, fixture *legStatesFixture) *http.Request

	wantStatus int    // 0 when the request reaches next
	wantOn     string // verdict header with the setting on
	wantOff    string // verdict header with the setting off; empty means no header
}

// legStatesFixture is the router of one case with the healthy clients it was bound to.
type legStatesFixture struct {
	b             *Bouncer
	captchaCookie string // a valid gate cookie of the router's captcha, when the case has one
	counter       *testRateLimitCounter
	lapiClient    *lapi.Client
	store         *decisionstore.Store
	passed        bool
	passedHeader  http.Header // the response header map as next received it
}

// newLegStatesFixture builds the router of testCase through New and binds its healthy legs.
func newLegStatesFixture(t *testing.T, testCase legStatesCase, mode legStatesMode) *legStatesFixture {
	t.Helper()
	cfg := configuration.New()
	cfg.BouncerEnabled = true
	cfg.BouncerRemediationHeadersCustomName = mode.headerName
	cfg.BouncerRemediationHeadersLegStates = mode.legStates
	cfg.BouncerActionRules = testCase.rules
	cfg.RateLimitEnabled = true
	cfg.RateLimitBuckets = []ratelimit.BucketRule{perIPTestBucket("per-ip", 100)}
	if testCase.change != nil {
		testCase.change(cfg)
	}
	legs := testCase.legs
	if legs == (Subscriptions{}) {
		legs = Subscriptions{LAPI: true, RateLimit: true, AppSec: true, ModSec: true}
	}
	legs.Captcha = testCase.captcha

	fixture := &legStatesFixture{counter: &testRateLimitCounter{counts: map[string]int64{}}}
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		fixture.passed = true
		fixture.passedHeader = rw.Header().Clone()
		_, _ = rw.Write([]byte("origin"))
	})
	b, err := New(next, "router", cfg, trustedIPCheckers(t, cfg), legs, logger.New("ERROR"))
	if err != nil {
		t.Fatal(err)
	}
	b.banTemplate = template.Must(template.New("ban").Parse("banned {{ .RemediationReason }}"))
	b.banTemplateContentType = "text/html; charset=utf-8"
	fixture.b = b

	// Bind a healthy client for each leg the router uses.
	if legs.LAPI {
		fixture.lapiClient, fixture.store = lapi.NewTestClient(logger.New("ERROR"))
		fixture.lapiClient.SetStreamHealthyForTest(true)
		fixture.store.MarkStreamReady()
		bindTestLAPI(b, fixture.lapiClient)
	}
	if legs.RateLimit {
		bindTestRateLimit(b, newTestRateLimitClient(t, cfg, fixture.counter))
	}
	if legs.AppSec {
		fixture.bindAppsec(t, appsecAnswers(http.StatusOK, `{"action":"allow"}`))
	}
	if legs.ModSec {
		fixture.bindModsec(t, func(http.ResponseWriter, *http.Request) {})
	}
	if legs.Captcha {
		captchaClient := testSiteverifyCaptchaClient(t)
		bindTestCaptcha(b, captchaClient)
		fixture.captchaCookie = solveTestGateCookie(t, captchaClient)
	}
	if testCase.prepare != nil {
		testCase.prepare(t, fixture)
	}
	return fixture
}

// bindAppsec binds an AppSec client whose listener answers with verdict.
func (fixture *legStatesFixture) bindAppsec(t *testing.T, verdict http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(verdict)
	t.Cleanup(server.Close)
	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	bindTestAppSec(fixture.b, appsec.NewTestClient(serverURL, server.Client(), logger.New("ERROR")))
}

// bindModsec binds a ModSec client whose sidecar answers with verdict. Its body limit is 8 bytes.
func (fixture *legStatesFixture) bindModsec(t *testing.T, verdict http.HandlerFunc) {
	t.Helper()
	bindTestModSec(fixture.b, modsecWithSidecar(t, verdict, 0))
}

// bindLapiMode binds a real client in mode against a LAPI that answers with handler, on store (nil: memory).
func (fixture *legStatesFixture) bindLapiMode(t *testing.T, mode string, store *decisionstore.Store, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := configuration.New()
	cfg.LapiMode = mode
	cfg.LapiHost = serverURL.Host
	cfg.LapiKey = "test-key"
	cfg.LapiMetricsUpdateIntervalSeconds = 0
	if store == nil {
		store = decisionstore.NewMemory(logger.New("ERROR"))
	}
	client, err := lapi.New(cfg, logger.New("ERROR"), "test", store, "owner", "bind")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	bindLiveTestLAPI(fixture.b, client)
}

// legStatesAnswer is what one request got: the response as sent, or the headers next received.
type legStatesAnswer struct {
	status int // 0 when the request reached next
	header http.Header
	body   string
}

// serve runs the request of testCase. The client address is testCaptchaRemoteIP, unless the request set one.
func (fixture *legStatesFixture) serve(t *testing.T, testCase legStatesCase) legStatesAnswer {
	t.Helper()
	req := legStatesRequest(http.MethodGet, "/")
	if testCase.request != nil {
		req = testCase.request(t, fixture)
	}
	fixture.passed = false
	rw := httptest.NewRecorder()
	fixture.b.ServeHTTP(rw, req)
	result := rw.Result()
	defer func() { _ = result.Body.Close() }()
	body, err := io.ReadAll(result.Body)
	if err != nil {
		t.Fatal(err)
	}
	if fixture.passed {
		return legStatesAnswer{header: fixture.passedHeader, body: string(body)}
	}
	return legStatesAnswer{status: result.StatusCode, header: result.Header, body: string(body)}
}

// legStatesRequest is a bodyless request for target from testCaptchaRemoteIP.
func legStatesRequest(method, target string) *http.Request {
	req := httptest.NewRequest(method, "http://example.com"+target, nil)
	req.RemoteAddr = testCaptchaRemoteIP + ":1"
	return req
}

// legStatesBodyRequest is a POST from testCaptchaRemoteIP with a declared 100-byte body.
func legStatesBodyRequest(body io.Reader) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", body)
	req.RemoteAddr = testCaptchaRemoteIP + ":1"
	req.ContentLength = 100
	return req
}

// runLegStatesCase runs testCase in the three modes. With the setting on, the header as sent is one finished
// value and exactly wantOn. With it off it is exactly wantOff. Without a header name there is none. Status,
// body, and every other header are the same in the three modes.
func runLegStatesCase(t *testing.T, testCase legStatesCase) {
	t.Helper()
	t.Run(testCase.name, func(t *testing.T) {
		on := newLegStatesFixture(t, testCase, legStatesOn()).serve(t, testCase)
		assertFinishedVerdict(t, on.header, testCase.wantOn)
		off := newLegStatesFixture(t, testCase, legStatesOff()).serve(t, testCase)
		assertVerdictWithoutLegStates(t, off.header, testCase.wantOff)
		noName := newLegStatesFixture(t, testCase, legStatesNoName()).serve(t, testCase)
		if values, ok := noName.header[""]; ok {
			t.Fatalf("no name: header with an empty name, values=%q", values)
		}
		for mode, answer := range map[string]legStatesAnswer{"on": on, "off": off, "no name": noName} {
			if answer.status != testCase.wantStatus {
				t.Fatalf("%s: status=%d want %d (0 is next)", mode, answer.status, testCase.wantStatus)
			}
			if answer.body != on.body {
				t.Fatalf("%s: body=%q, with the setting on %q", mode, answer.body, on.body)
			}
			assertSameOtherHeaders(t, mode, answer.header, on.header)
		}
	})
}

// finishedVerdict is a complete value: a= first, then members, each key=value with no space between members.
var finishedVerdict = regexp.MustCompile(`^a=[^,]+(,[a-z-]+=("([^"\\]|\\.)*"|[^,]+))*$`)

// assertFinishedVerdict checks the header as sent: one value, starting with a=, no repeated key, exactly want.
func assertFinishedVerdict(t *testing.T, header http.Header, want string) {
	t.Helper()
	values := header.Values(legStatesHeader)
	if len(values) != 1 {
		t.Fatalf("header values=%q want exactly one", values)
	}
	if !finishedVerdict.MatchString(values[0]) {
		t.Fatalf("header=%q is not a finished value", values[0])
	}
	seen := map[string]bool{}
	for _, member := range strings.Split(values[0], ",") {
		key, _, _ := strings.Cut(member, "=")
		if seen[key] {
			t.Fatalf("header=%q repeats %s", values[0], key)
		}
		seen[key] = true
	}
	if values[0] != want {
		t.Fatalf("header=%q want %q", values[0], want)
	}
}

// assertVerdictWithoutLegStates checks the header as sent with the setting off: exactly want, or none when empty.
func assertVerdictWithoutLegStates(t *testing.T, header http.Header, want string) {
	t.Helper()
	values := header.Values(legStatesHeader)
	if want == "" && len(values) == 0 {
		return
	}
	if len(values) != 1 || values[0] != want {
		t.Fatalf("setting off: header values=%q want %q", values, want)
	}
}

// assertSameOtherHeaders checks that got and want differ in the verdict header at most. The gate cookie and
// Date carry the time, so only their presence counts.
func assertSameOtherHeaders(t *testing.T, mode string, got, want http.Header) {
	t.Helper()
	rendered := func(header http.Header) string {
		clone := header.Clone()
		clone.Del(legStatesHeader)
		for _, timed := range []string{"Date", "Set-Cookie"} {
			if clone.Get(timed) != "" {
				clone.Set(timed, "present")
			}
		}
		var text strings.Builder
		_ = clone.Write(&text)
		return text.String()
	}
	if rendered(got) != rendered(want) {
		t.Fatalf("%s: headers\n%s\nwith the setting on\n%s", mode, rendered(got), rendered(want))
	}
}

// hangUpTestAddress is a host:port that closes every connection without an answer. The port stays taken until
// the test ends, so no server of a test package that runs in parallel can get it.
func hangUpTestAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	return listener.Addr().String()
}

// bindUnreachableAppsec binds an AppSec client whose listener is down.
func bindUnreachableAppsec(t *testing.T, fixture *legStatesFixture) {
	t.Helper()
	serverURL := &url.URL{Scheme: "http", Host: hangUpTestAddress(t)}
	bindTestAppSec(fixture.b, appsec.NewTestClient(serverURL, http.DefaultClient, slog.New(slog.NewTextHandler(io.Discard, nil))))
}

// bindFailingModsec binds a ModSec client whose sidecar answers 503.
func bindFailingModsec(t *testing.T, fixture *legStatesFixture) {
	t.Helper()
	fixture.bindModsec(t, func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusServiceUnavailable) })
}

// bindBufferedRateLimitWithoutRedis binds a buffered sliding window whose Redis is down: it counts locally.
func bindBufferedRateLimitWithoutRedis(t *testing.T, fixture *legStatesFixture) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	client, err := ratelimit.Open(ctx, t.Name(), ratelimit.Settings{
		Buckets: []ratelimit.BucketRule{perIPTestBucket("per-ip", 100)},
		Policy:  ratelimit.Policy{FailureAction: configuration.FailureActionBan, BackOffAction: configuration.FailureActionBan, StatusCode: http.StatusTooManyRequests},
		Redis:   ratelimit.RedisSettings{Host: hangUpTestAddress(t), SyncRate: time.Second},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); client.Close() })
	bindTestRateLimit(fixture.b, client)
}
