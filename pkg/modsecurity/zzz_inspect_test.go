package modsecurity

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/admission"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/wafhop"
)

func newTestClient(t *testing.T, cfg *configuration.Config) *Client {
	t.Helper()
	client, err := New(cfg, slog.Default(), "test", "n", "k")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func getRequest(target string) *http.Request {
	return httptest.NewRequest(http.MethodGet, target, nil)
}

// inbound wraps req as the bouncer does before it calls Inspect.
func inbound(req *http.Request) clientrequest.Request {
	return clientrequest.New(req, "192.0.2.1", nil)
}

// mustAllow fails unless Inspect answered allow (nil response, nil error).
func mustAllow(t *testing.T, client *Client, req *http.Request) {
	t.Helper()
	resp, err := client.Inspect(inbound(req), nil)
	if err != nil || resp != nil {
		t.Fatalf("want allow, got resp=%v err=%v", resp, err)
	}
}

// mustBlock fails unless Inspect answered a block, and returns the client response WriteBlock wrote.
func mustBlock(t *testing.T, client *Client, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	resp, err := client.Inspect(inbound(req), nil)
	if err != nil || resp == nil {
		t.Fatalf("want block, got resp=%v err=%v", resp, err)
	}
	rw := httptest.NewRecorder()
	rw.Header().Set("X-Remediation", "a=ban,r=modsec")
	WriteBlock(rw, resp)
	return rw
}

// mustFail fails unless Inspect answered nil with an error matching want.
func mustFail(t *testing.T, client *Client, req *http.Request, want error) {
	t.Helper()
	resp, err := client.Inspect(inbound(req), nil)
	if resp != nil || !errors.Is(err, want) {
		t.Fatalf("want %v, got resp=%v err=%v", want, resp, err)
	}
}

func TestInspect_sidecarGetsOriginFormURI(t *testing.T) {
	var got string
	sidecar := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.RequestURI
	}))
	defer sidecar.Close()
	client := newTestClient(t, testModsecConfig(sidecar.URL))
	for target, want := range map[string]string{
		"/a%2Fb?q=%20x":          "/a%2Fb?q=%20x",
		"http://h.example/a?q=1": "/a?q=1",
		"http://h.example":       "/",
		"x:y?q=1":                "/?q=1",
	} {
		requestURL, err := url.ParseRequestURI(target)
		if err != nil {
			t.Fatal(err)
		}
		req := getRequest("http://example.com/")
		req.URL = requestURL
		got = ""
		mustAllow(t, client, req)
		if got != want {
			t.Errorf("target %q reached the sidecar as %q, want %q", target, got, want)
		}
	}
}

// TestAppendRequestURI covers what the visitor can put in the URL: it changes the path and the query, never the
// host, and the sidecar gets the same URI as AppSec (OriginFormURI).
func TestAppendRequestURI(t *testing.T) {
	visitorURLs := []struct {
		name string
		url  url.URL
		want string
	}{
		{"path and query", url.URL{Path: "/a", RawQuery: "q=1"}, "/a?q=1"},
		{"empty path", url.URL{}, "/"},
		{"absolute form", url.URL{Scheme: "http", Host: "other", Path: "/a"}, "/a"},
		{"opaque", url.URL{Scheme: "x", Opaque: "@other/x", RawQuery: "q=1"}, "/?q=1"},
		{"encoded slash", url.URL{Path: "/a/b", RawPath: "/a%2Fb"}, "/a%2Fb"},
		{"raw path that does not match the path", url.URL{Path: "/a b", RawPath: "/other"}, "/a%20b"},
		{"dot segments", url.URL{Path: "/a/../../etc/./passwd"}, "/a/../../etc/./passwd"},
		{"double slash", url.URL{Path: "//other/x"}, "//other/x"},
		{"question marks", url.URL{Path: "/a?b", RawQuery: "c?d"}, "/a%3Fb?c?d"},
		{"at sign without a leading slash", url.URL{Path: "@other/x"}, "/@other/x"},
		{"port digits without a leading slash", url.URL{Path: "80/x"}, "/80/x"},
		{"encoded slash without a leading slash", url.URL{Path: "/x", RawPath: "%2Fx"}, "/%2Fx"},
		{"asterisk", url.URL{Path: "*"}, "/*"},
	}
	for _, prefix := range []string{"", "/inspect", "/in%2Fspect"} {
		for _, tt := range visitorURLs {
			t.Run(prefix+" "+tt.name, func(t *testing.T) {
				sidecarURL, err := url.Parse("http://waf:8080" + prefix)
				if err != nil {
					t.Fatal(err)
				}
				appendRequestURI(sidecarURL, &tt.url)
				if sidecarURL.Scheme != "http" || sidecarURL.Host != "waf:8080" || sidecarURL.User != nil {
					t.Fatalf("the visitor changed the sidecar address: %q", sidecarURL)
				}
				if got := sidecarURL.RequestURI(); got != prefix+tt.want {
					t.Fatalf("got %q, want %q", got, prefix+tt.want)
				}
				if appsecURI := inbound(&http.Request{URL: &tt.url}).OriginFormURI(); appsecURI != tt.want {
					t.Fatalf("AppSec gets %q, the sidecar gets %q", appsecURI, tt.want)
				}
			})
		}
	}
}

func TestInspect_cleanGETAllows(t *testing.T) {
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com:443" {
			t.Errorf("Host=%q want example.com:443", r.Host)
		}
		if r.Header.Get("X-Real-IP") != "" {
			t.Error("plugin must not set X-Real-IP")
		}
		_, _ = w.Write([]byte("ok-body"))
	}))
	defer sidecar.Close()
	client := newTestClient(t, testModsecConfig(sidecar.URL))
	req := getRequest("http://example.com:443/")
	req.Host = "example.com:443"
	mustAllow(t, client, req)
}

func TestWriteBlock_copiesEndToEndHeadersAndBody(t *testing.T) {
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close")
		w.Header().Set("Server", "crs")
		w.Header().Set("X-Block", "yes")
		http.Error(w, "blocked-by-crs", http.StatusForbidden)
	}))
	defer sidecar.Close()
	client := newTestClient(t, testModsecConfig(sidecar.URL))
	rw := mustBlock(t, client, getRequest("http://example.com/?test=../etc"))
	if rw.Code != http.StatusForbidden {
		t.Fatalf("status=%d want 403", rw.Code)
	}
	if rw.Header().Get("Connection") == "close" || rw.Header().Get("Server") == "crs" {
		t.Fatalf("hop-by-hop and Server must not be copied, headers=%v", rw.Header())
	}
	if rw.Header().Get("X-Block") != "yes" {
		t.Fatal("application header must be copied")
	}
	if rw.Header().Get("X-Remediation") != "a=ban,r=modsec" {
		t.Fatal("a header the bouncer set before WriteBlock must survive")
	}
	if !strings.Contains(rw.Body.String(), "blocked-by-crs") {
		t.Fatalf("body=%q must be the sidecar page", rw.Body.String())
	}
}

func TestWriteBlock_cacheControl(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		cacheControl string
		want         string
	}{
		{name: "sidecar sends none: no-store default", status: http.StatusNotFound, want: "no-cache, no-store"},
		{name: "sidecar value wins", status: http.StatusForbidden, cacheControl: "max-age=60", want: "max-age=60"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, cacheControl := tt.status, tt.cacheControl
			sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if cacheControl != "" {
					w.Header().Set("Cache-Control", cacheControl)
				}
				http.Error(w, "blocked-by-crs", status)
			}))
			defer sidecar.Close()
			client := newTestClient(t, testModsecConfig(sidecar.URL))
			rw := mustBlock(t, client, getRequest("http://example.com/?test=../etc"))
			if rw.Code != tt.status {
				t.Fatalf("status=%d want %d", rw.Code, tt.status)
			}
			if got := rw.Header().Values("Cache-Control"); len(got) != 1 || got[0] != tt.want {
				t.Fatalf("Cache-Control=%q want exactly %q", got, tt.want)
			}
		})
	}
}

func TestInspect_sidecar3xxIsBlockNotFollowed(t *testing.T) {
	followed := 0
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/next" {
			followed++
			return
		}
		http.Redirect(w, r, "/next", http.StatusFound)
	}))
	defer sidecar.Close()
	client := newTestClient(t, testModsecConfig(sidecar.URL))
	if rw := mustBlock(t, client, getRequest("http://example.com/")); rw.Code != http.StatusFound {
		t.Fatalf("status=%d want 302", rw.Code)
	}
	if followed != 0 {
		t.Fatal("plugin must not follow sidecar redirect")
	}
}

func TestInspect_sidecar5xxIsUnavailable(t *testing.T) {
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "sidecar-5xx-marker", http.StatusServiceUnavailable)
	}))
	defer sidecar.Close()
	client := newTestClient(t, testModsecConfig(sidecar.URL))
	mustFail(t, client, getRequest("http://example.com/"), ErrUnavailable)
}

func TestInspect_sidecarTransportErrorIsUnavailable(t *testing.T) {
	client := newTestClient(t, testModsecConfig("http://127.0.0.1:1"))
	mustFail(t, client, getRequest("http://example.com/"), ErrUnavailable)
}

// The unreachable ERROR carries the transport cause, but not the visitor's path or query.
func TestInspect_unreachableLogsCauseWithoutVisitorURL(t *testing.T) {
	logger.ResetDebounceForTest()
	var logs bytes.Buffer
	client, err := New(testModsecConfig("http://127.0.0.1:1"), slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})), "test", "n", "k")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	mustFail(t, client, getRequest("http://example.com/visitor-path?token=visitor-secret"), ErrUnavailable)
	if !strings.Contains(logs.String(), MsgUnavailable) || !strings.Contains(logs.String(), `error="dial tcp 127.0.0.1:1`) {
		t.Fatalf("unreachable ERROR missing the dial error\n%s", logs.String())
	}
	if strings.Contains(logs.String(), "visitor-path") || strings.Contains(logs.String(), "visitor-secret") {
		t.Fatalf("unreachable ERROR leaked the visitor URL\n%s", logs.String())
	}
}

func TestTransportCause_keepsAnErrorWithoutURL(t *testing.T) {
	plain := errors.New("plain")
	if got := transportCause(plain); !errors.Is(got, plain) {
		t.Fatalf("transportCause(plain)=%v", got)
	}
}

// A sidecar call that times out after the client left is the shared client-disconnected outcome.
func TestInspect_inboundCancelIsClientDisconnected(t *testing.T) {
	started := make(chan struct{})
	sidecar := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer sidecar.Close()
	cfg := testModsecConfig(sidecar.URL)
	// The cancel does not end the call, so this timeout does.
	cfg.ModsecHTTPTimeout = "500ms"
	client := newTestClient(t, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := client.Inspect(inbound(getRequest("http://example.com/").WithContext(ctx)), nil)
		done <- err
	}()
	<-started
	cancel()
	if err := <-done; !errors.Is(err, wafhop.ErrClientDisconnected) {
		t.Fatalf("err=%v want wafhop.ErrClientDisconnected", err)
	}
}

func TestInspect_gateSkipsSidecarAfterTripAndLogsOnce(t *testing.T) {
	sidecarHits := 0
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sidecarHits++
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer sidecar.Close()
	cfg := testModsecConfig(sidecar.URL)
	cfg.ModsecUnhealthyBackOffPeriodSecs = 30
	logger.ResetDebounceForTest()
	var logs bytes.Buffer
	client, err := New(cfg, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})), "test", "n", "k")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for range admission.TripFailures {
		mustFail(t, client, getRequest("http://example.com/"), ErrUnavailable)
	}
	for range 3 {
		mustFail(t, client, getRequest("http://example.com/"), ErrGateSkip)
	}
	if sidecarHits != admission.TripFailures {
		t.Fatalf("sidecar hits=%d want %d", sidecarHits, admission.TripFailures)
	}
	if got := strings.Count(logs.String(), MsgBackoffStarted); got != 1 {
		t.Fatalf("%q lines=%d want 1 for three skipped requests\n%s", MsgBackoffStarted, got, logs.String())
	}
	if got := strings.Count(logs.String(), MsgUnavailable); got != 1 {
		t.Fatalf("%q lines=%d want 1 (debounced)\n%s", MsgUnavailable, got, logs.String())
	}
}

// More canceled requests than the failure budget: none of them may count as a sidecar failure.
func TestInspect_inboundCancelDoesNotTripGate(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	block := true
	started := make(chan struct{}, 1)
	sidecar := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		blocking := block
		mu.Unlock()
		if blocking {
			started <- struct{}{}
			<-r.Context().Done()
		}
	}))
	defer sidecar.Close()
	cfg := testModsecConfig(sidecar.URL)
	// The cancel does not end the call, so this timeout does.
	cfg.ModsecHTTPTimeout = "500ms"
	cfg.ModsecUnhealthyBackOffPeriodSecs = 30
	client := newTestClient(t, cfg)
	for i := range admission.TripFailures + 1 {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := client.Inspect(inbound(getRequest("http://example.com/").WithContext(ctx)), nil)
			done <- err
		}()
		<-started
		cancel()
		if err := <-done; !errors.Is(err, wafhop.ErrClientDisconnected) {
			t.Fatalf("cancel #%d err=%v want wafhop.ErrClientDisconnected", i+1, err)
		}
	}
	mu.Lock()
	block = false
	mu.Unlock()
	mustAllow(t, client, getRequest("http://example.com/"))
	mu.Lock()
	defer mu.Unlock()
	if want := admission.TripFailures + 2; hits != want {
		t.Fatalf("sidecar hits=%d want %d", hits, want)
	}
}

// A GET with a body is inspected like a POST: CRS rules 920170/920171 decide, not the plugin.
func TestInspect_getWithBodyReachesSidecar(t *testing.T) {
	var gotBody string
	var gotLength int64
	sidecar := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotBody, gotLength = string(body), r.ContentLength
	}))
	defer sidecar.Close()
	client := newTestClient(t, testModsecConfig(sidecar.URL))
	mustAllow(t, client, httptest.NewRequest(http.MethodGet, "http://example.com/", strings.NewReader("x")))
	if gotBody != "x" || gotLength != 1 {
		t.Fatalf("sidecar body=%q length=%d want x and 1", gotBody, gotLength)
	}
}

func TestInspect_doesNotAppendRemoteAddrToXFF(t *testing.T) {
	var gotXFF string
	sidecar := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotXFF = r.Header.Get("X-Forwarded-For")
	}))
	defer sidecar.Close()
	client := newTestClient(t, testModsecConfig(sidecar.URL))
	req := getRequest("http://example.com/")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	req.RemoteAddr = "192.0.2.1:1234"
	mustAllow(t, client, req)
	if gotXFF != "203.0.113.9" {
		t.Fatalf("XFF=%q; plugin must not append RemoteAddr", gotXFF)
	}
}

func TestInspect_bodyOverLimitIsTooLargeWithoutSidecar(t *testing.T) {
	sidecarHits := 0
	sidecar := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		sidecarHits++
	}))
	defer sidecar.Close()
	cfg := testModsecConfig(sidecar.URL)
	cfg.ModsecBodyLimit = 4
	client := newTestClient(t, cfg)
	mustAllow(t, client, httptest.NewRequest(http.MethodPost, "http://example.com/", strings.NewReader("1234")))
	mustFail(t, client, httptest.NewRequest(http.MethodPost, "http://example.com/", strings.NewReader("12345")), ErrBodyTooLarge)
	if sidecarHits != 1 {
		t.Fatalf("sidecar hits=%d want 1 (only the body at the limit)", sidecarHits)
	}
}

func TestInspect_restoresBodyForNext(t *testing.T) {
	sidecar := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer sidecar.Close()
	client := newTestClient(t, testModsecConfig(sidecar.URL))
	req := httptest.NewRequest(http.MethodPost, "http://example.com/", strings.NewReader("payload"))
	mustAllow(t, client, req)
	got, _ := io.ReadAll(req.Body)
	if string(got) != "payload" {
		t.Fatalf("restored body=%q want payload", got)
	}
}

// newUnknownLengthTestRequest is an HTTP/2 request with body and no Content-Length.
func newUnknownLengthTestRequest(method string, body io.ReadCloser) *http.Request {
	req := httptest.NewRequest(method, "http://example.com/", nil)
	req.ProtoMajor = 2
	req.ContentLength = -1
	req.Body = body
	return req
}

// A body without Content-Length reaches the sidecar with its bytes, on any method, and is restored
// for next. There is no failure-action input: leaving out Content-Length never skips CRS.
func TestInspect_unknownLengthBodyReachesSidecar(t *testing.T) {
	sidecarBodies := []string{}
	sidecar := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		sidecarBodies = append(sidecarBodies, r.Method+" "+string(got))
	}))
	defer sidecar.Close()
	client := newTestClient(t, testModsecConfig(sidecar.URL))
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodGet} {
		req := newUnknownLengthTestRequest(method, io.NopCloser(strings.NewReader("a=0&")))
		mustAllow(t, client, req)
		if got, _ := io.ReadAll(req.Body); string(got) != "a=0&" {
			t.Fatalf("%s: restored body=%q want a=0&", method, got)
		}
	}
	want := []string{"POST a=0&", "PUT a=0&", "PATCH a=0&", "DELETE a=0&", "GET a=0&"}
	if strings.Join(sidecarBodies, "|") != strings.Join(want, "|") {
		t.Fatalf("sidecar got %q want %q", sidecarBodies, want)
	}
}

// The restic shape: an empty HTTP/2 POST with no Content-Length reaches the sidecar and is allowed.
func TestInspect_emptyUnknownLengthPostIsAllowed(t *testing.T) {
	sidecarHits := 0
	sidecar := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sidecarHits++ }))
	defer sidecar.Close()
	client := newTestClient(t, testModsecConfig(sidecar.URL))
	mustAllow(t, client, newUnknownLengthTestRequest(http.MethodPost, io.NopCloser(strings.NewReader(""))))
	if sidecarHits != 1 {
		t.Fatalf("sidecar hits=%d want 1", sidecarHits)
	}
}

// A body without Content-Length that never ends is ErrBodyReadTimeout after modsecBodyReadTimeout,
// and the sidecar is not called.
func TestInspect_stalledUnknownLengthBodyTimesOut(t *testing.T) {
	sidecarHits := 0
	sidecar := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sidecarHits++ }))
	defer sidecar.Close()
	client := newTestClient(t, testModsecConfig(sidecar.URL))
	client.bodyReadTimeout = 50 * time.Millisecond
	body := newStallingTestBody()
	defer func() { _ = body.Close() }()
	started := time.Now()
	mustFail(t, client, newUnknownLengthTestRequest(http.MethodPost, body), wafhop.ErrBodyReadTimeout)
	if sidecarHits != 0 {
		t.Fatalf("sidecar hits=%d want 0", sidecarHits)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("Inspect returned after %v, want about 50ms", elapsed)
	}
}

// A body without Content-Length over modsecBodyLimit is ErrBodyTooLarge, as with a declared length.
func TestInspect_unknownLengthBodyOverLimitIsTooLarge(t *testing.T) {
	sidecarHits := 0
	sidecar := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sidecarHits++ }))
	defer sidecar.Close()
	cfg := testModsecConfig(sidecar.URL)
	cfg.ModsecBodyLimit = 4
	client := newTestClient(t, cfg)
	mustFail(t, client, newUnknownLengthTestRequest(http.MethodPost, io.NopCloser(strings.NewReader("12345"))), ErrBodyTooLarge)
	if sidecarHits != 0 {
		t.Fatalf("sidecar hits=%d want 0", sidecarHits)
	}
}

// A client that resets mid-upload is the shared client-disconnected outcome, not a sidecar failure.
func TestInspect_clientGoneMidBodyIsClientDisconnected(t *testing.T) {
	client := newTestClient(t, testModsecConfig("http://127.0.0.1:1"))
	req := httptest.NewRequest(http.MethodPost, "http://example.com/", nil)
	req.Body = io.NopCloser(io.MultiReader(strings.NewReader("part"), &errReader{err: io.ErrUnexpectedEOF}))
	mustFail(t, client, req, wafhop.ErrClientDisconnected)
}

// The sidecar copy carries no hop-by-hop header, so an HTTPS sidecar speaking HTTP/2 accepts a WebSocket handshake.
func TestInspect_sidecarCopyOmitsHopByHop(t *testing.T) {
	var seen http.Header
	sidecar := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
	}))
	defer sidecar.Close()
	client := newTestClient(t, testModsecConfig(sidecar.URL))
	req := getRequest("http://example.com/ws")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	mustAllow(t, client, req)
	if seen.Get("Upgrade") != "" || seen.Get("Sec-WebSocket-Key") == "" {
		t.Fatalf("sidecar headers=%v", seen)
	}
	if req.Header.Get("Upgrade") != "websocket" {
		t.Fatal("the inbound request keeps its Upgrade header for next")
	}
}

// stallingTestBody blocks every Read until Close, the way an HTTP/2 stream that never ends blocks
// until its handler closes the body.
type stallingTestBody struct {
	once sync.Once
	cut  chan struct{}
}

// newStallingTestBody returns a body that stalls until it is closed.
func newStallingTestBody() *stallingTestBody {
	return &stallingTestBody{cut: make(chan struct{})}
}

// Read blocks until Close, then fails like a closed HTTP/2 request body.
func (b *stallingTestBody) Read([]byte) (int, error) {
	<-b.cut
	return 0, errors.New("http2: request body closed due to handler exiting")
}

// Close unblocks Read.
func (b *stallingTestBody) Close() error {
	b.once.Do(func() { close(b.cut) })
	return nil
}

type errReader struct{ err error }

func (e *errReader) Read([]byte) (int, error) { return 0, e.err }

// TestInspect_hangHonorsModsecTimeout mirrors TestQuery_HangHonorsAppsecOverride: a sidecar that never
// answers is ErrUnavailable after modsecHttpTimeout (sub-second here), not after a default timeout.
func TestInspect_hangHonorsModsecTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	cfg := testModsecConfig("http://" + listener.Addr().String())
	cfg.ModsecHTTPTimeout = "300ms"
	client := newTestClient(t, cfg)
	started := time.Now()
	mustFail(t, client, getRequest("http://example.com/"), ErrUnavailable)
	if elapsed := time.Since(started); elapsed >= time.Second {
		t.Fatalf("Inspect took %v, want about the 300ms timeout", elapsed)
	}
}

// TestInspect_probeOutlivesItsClient: a probe whose client leaves the line still reaches the WAF and ends the backoff. Dropped, it would report nothing and keep the leg in backoff.
func TestInspect_probeOutlivesItsClient(t *testing.T) {
	var healthy atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !healthy.Load() {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	cfg := testModsecConfig(srv.URL)
	cfg.ModsecUnhealthyBackOffPeriodSecs = 1
	cfg.ModsecQueueEnabled = true
	client := newTestClient(t, cfg)
	inspect := func(ctx context.Context) error {
		_, err := client.Inspect(inbound(getRequest("http://example.com/").WithContext(ctx)), nil)
		return err
	}
	for range admission.TripFailures {
		_ = inspect(context.Background())
	}
	healthy.Store(true)
	time.Sleep(1100 * time.Millisecond) // the backoff period
	queue := client.queue
	for range cap(queue) {
		queue <- struct{}{} // every place is taken, so the probe waits
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- inspect(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	time.Sleep(50 * time.Millisecond)
	for range cap(queue) {
		<-queue
	}
	if err := <-done; err != nil {
		t.Fatalf("probe err=%v want the WAF's answer", err)
	}
	if err := inspect(context.Background()); err != nil {
		t.Fatalf("request after the probe err=%v want the backoff ended", err)
	}
}
