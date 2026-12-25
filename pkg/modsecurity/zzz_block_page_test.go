package modsecurity

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/admission"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/wafhop"
)

// writePartOfPage sends the 403 and the start of its page.
func writePartOfPage(rw http.ResponseWriter) {
	rw.WriteHeader(http.StatusForbidden)
	_, _ = rw.Write([]byte("part of the page"))
	_ = http.NewResponseController(rw).Flush()
}

// A sidecar that blocks but whose page cannot be relayed is neither an allow nor a failure, however many
// times in a row it happens.
func TestInspect_unusableBlockPage(t *testing.T) {
	tests := []struct {
		name string
		page http.HandlerFunc
	}{
		{name: "over the cap", page: func(rw http.ResponseWriter, _ *http.Request) {
			rw.WriteHeader(http.StatusForbidden)
			_, _ = rw.Write([]byte(strings.Repeat("x", wafhop.ResponseBodyLimit+1)))
		}},
		{name: "cut in the middle", page: func(rw http.ResponseWriter, _ *http.Request) {
			writePartOfPage(rw)
			panic(http.ErrAbortHandler)
		}},
		{name: "stalled until modsecHttpTimeout", page: func(rw http.ResponseWriter, r *http.Request) {
			writePartOfPage(rw)
			<-r.Context().Done()
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sidecar := httptest.NewServer(tt.page)
			defer sidecar.Close()
			cfg := testModsecConfig(sidecar.URL)
			cfg.ModsecHTTPTimeout = "200ms"
			cfg.ModsecUnhealthyBackOffPeriodSecs = 30
			logger.ResetDebounceForTest()
			var logs bytes.Buffer
			client, err := New(cfg, slog.New(slog.NewTextHandler(&logs, nil)), "test", "n", "k")
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			// More than the gate's failure budget: a gate skip would be ErrGateSkip.
			for range admission.TripFailures + 1 {
				mustFail(t, client, getRequest("http://example.com/visitor-path"), ErrBlockPageUnusable)
			}
			if got := strings.Count(logs.String(), MsgBlockPageUnusable); got != 1 || !strings.Contains(logs.String(), "statusCode=403") {
				t.Fatalf("%q lines=%d want 1 with the status\n%s", MsgBlockPageUnusable, got, logs.String())
			}
			if strings.Contains(logs.String(), "visitor-path") {
				t.Fatalf("the WARN leaked the visitor URL\n%s", logs.String())
			}
		})
	}
}

// A client that leaves while the page is read is client disconnected, not an unusable page.
func TestInspect_cancelDuringBlockPageIsClientDisconnected(t *testing.T) {
	started := make(chan struct{})
	sidecar := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		writePartOfPage(rw)
		close(started)
		<-r.Context().Done()
	}))
	defer sidecar.Close()
	client := newTestClient(t, testModsecConfig(sidecar.URL))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-started
		cancel()
	}()
	mustFail(t, client, getRequest("http://example.com/").WithContext(ctx), wafhop.ErrClientDisconnected)
}

// The client gets the status, the page and its length through a real server, whatever the sidecar framing.
func TestWriteBlock_contentLengthAndPage(t *testing.T) {
	page := strings.Repeat("p", 5000)
	sidecar := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			rw.Header().Set("Location", "/denied")
			rw.WriteHeader(http.StatusFound)
		case "/not-modified":
			rw.Header().Set("ETag", `"x"`)
			rw.WriteHeader(http.StatusNotModified)
		case "/chunked":
			rw.WriteHeader(http.StatusForbidden)
			_ = http.NewResponseController(rw).Flush()
			_, _ = rw.Write([]byte(page))
		default:
			rw.Header().Set("Content-Length", "5000")
			rw.WriteHeader(http.StatusForbidden)
			if r.Method != http.MethodHead {
				_, _ = rw.Write([]byte(page))
			}
		}
	}))
	defer sidecar.Close()
	client := newTestClient(t, testModsecConfig(sidecar.URL))
	front := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		block, err := client.Inspect(r, nil)
		if err != nil || block == nil {
			t.Errorf("%s %s: block=%v err=%v", r.Method, r.URL.Path, block, err)
			return
		}
		if err := WriteBlock(rw, block); err != nil {
			t.Errorf("%s %s: write %v", r.Method, r.URL.Path, err)
		}
	}))
	defer front.Close()
	visitor := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	tests := []struct {
		method, path string
		status       int
		length       int64
		page         string
	}{
		{method: http.MethodGet, path: "/page", status: 403, length: 5000, page: page},
		{method: http.MethodGet, path: "/chunked", status: 403, length: 5000, page: page},
		{method: http.MethodHead, path: "/page", status: 403, length: 5000},
		{method: http.MethodGet, path: "/redirect", status: 302, length: 0},
		{method: http.MethodGet, path: "/not-modified", status: 304, length: 0},
	}
	for _, tt := range tests {
		req, _ := http.NewRequest(tt.method, front.URL+tt.path, nil)
		res, err := visitor.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, err := wafhop.ReadResponseBody(res)
		wafhop.ReleaseResponse(res)
		if err != nil || res.StatusCode != tt.status || res.ContentLength != tt.length || string(got) != tt.page {
			t.Errorf("%s %s: status=%d length=%d page=%d bytes err=%v, want %d, %d and %d bytes", tt.method, tt.path, res.StatusCode, res.ContentLength, len(got), err, tt.status, tt.length, len(tt.page))
		}
		if tt.path == "/redirect" && res.Header.Get("Location") != "/denied" {
			t.Errorf("Location=%q want /denied", res.Header.Get("Location"))
		}
	}
}

// A visitor who takes longer than modsecHttpTimeout to read the page still gets all of it.
func TestInspect_pageOutlivesModsecHTTPTimeout(t *testing.T) {
	sidecar := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusForbidden)
		_, _ = rw.Write([]byte(strings.Repeat("x", wafhop.ResponseBodyLimit)))
	}))
	defer sidecar.Close()
	cfg := testModsecConfig(sidecar.URL)
	cfg.ModsecHTTPTimeout = "500ms"
	client := newTestClient(t, cfg)
	block, err := client.Inspect(getRequest("http://example.com/"), nil)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(600 * time.Millisecond)
	rw := httptest.NewRecorder()
	if err := WriteBlock(rw, block); err != nil || rw.Body.Len() != wafhop.ResponseBodyLimit {
		t.Fatalf("err=%v page=%d bytes want %d", err, rw.Body.Len(), wafhop.ResponseBodyLimit)
	}
}

type brokenWriter struct{ *httptest.ResponseRecorder }

var errBrokenPipe = errors.New("broken pipe")

func (brokenWriter) Write([]byte) (int, error) { return 0, errBrokenPipe }

func TestWriteBlock_returnsTheWriteError(t *testing.T) {
	err := WriteBlock(brokenWriter{httptest.NewRecorder()}, &Block{StatusCode: http.StatusForbidden, Header: http.Header{}, Page: []byte("page")})
	if !errors.Is(err, errBrokenPipe) {
		t.Fatalf("err=%v want %v", err, errBrokenPipe)
	}
}
