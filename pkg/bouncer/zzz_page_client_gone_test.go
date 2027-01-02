package bouncer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"text/template"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
)

// lastStatusWriter keeps the last status it was given, as Traefik's access log does.
// When writeErr is set, Write runs onWrite and fails with it.
type lastStatusWriter struct {
	http.ResponseWriter

	status   int
	writeErr error
	onWrite  func()
}

func (w *lastStatusWriter) WriteHeader(status int) {
	first := w.status == 0
	w.status = status
	if first {
		w.ResponseWriter.WriteHeader(status)
	}
}

func (w *lastStatusWriter) Write(p []byte) (int, error) {
	if w.writeErr != nil {
		w.onWrite()
		return 0, w.writeErr
	}
	return w.ResponseWriter.Write(p)
}

// pageWriter is one page the plugin writes for a verdict, with the status and header it carries.
type pageWriter struct {
	name, header string
	status       int
	write        func(b *Bouncer, rw http.ResponseWriter, req *http.Request, page string)
}

// pageWriters are the ban page and the relayed AppSec challenge.
func pageWriters() []pageWriter {
	return []pageWriter{
		{"ban", "a=ban,r=lapi", http.StatusForbidden, func(b *Bouncer, rw http.ResponseWriter, req *http.Request, page string) {
			b.banTemplate = template.Must(template.New("ban").Parse(page))
			b.handleBanServeHTTP(rw, testClientRequest(req, "192.0.2.1"), nil, "TEST", headerReasonLAPI, "")
		}},
		{"challenge", "a=captcha,r=challenge", http.StatusOK, func(b *Bouncer, rw http.ResponseWriter, req *http.Request, page string) {
			b.handleAppsecResponseServeHTTP(rw, testClientRequest(req, "192.0.2.1"), nil, &appsec.Response{
				Action: appsec.ActionChallenge, HTTPStatus: http.StatusOK, UserBodyContent: page, UserCookies: []string{"c=1"},
			})
		}},
	}
}

func pageTestBouncer() (*Bouncer, *syncLogSink) {
	log, sink := newTestLogSink(slog.LevelDebug)
	return &Bouncer{log: log, remediationStatusCode: http.StatusForbidden, remediationCustomHeader: "X-Remediation", banTemplateContentType: "text/html"}, sink
}

// TestPage_clientGoneBeforeWriteAnswers499 proves a request already canceled gets 499 without the page,
// keeps the verdict in the remediation header, and logs nothing.
func TestPage_clientGoneBeforeWriteAnswers499(t *testing.T) {
	for _, page := range pageWriters() {
		t.Run(page.name, func(t *testing.T) {
			b, sink := pageTestBouncer()
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			rec := httptest.NewRecorder()
			page.write(b, rec, httptest.NewRequest(http.MethodGet, "http://example.com/", nil).WithContext(ctx), "PAGE")
			assertNoStore(t, rec, statusClientClosedRequest)
			if got := testVerdict(rec.Header().Get("X-Remediation")); got != page.header {
				t.Fatalf("X-Remediation=%q want %q", got, page.header)
			}
			if strings.Contains(rec.Body.String(), "PAGE") || rec.Header().Get("Set-Cookie") != "" {
				t.Fatalf("the page was written: %q %v", rec.Body.String(), rec.Header())
			}
			if sink.String() != "" {
				t.Fatalf("want no log, got %s", sink.String())
			}
		})
	}
}

// TestPage_writeFailure proves only a write that failed because the client left is recorded as 499 without a
// log line; a write deadline or a failure with the client still there keeps the status and the WARN.
func TestPage_writeFailure(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		canceled bool
		gone     bool
	}{
		{"client left", errors.New("client disconnected"), true, true},
		{"write deadline cancels the context", &net.OpError{Op: "write", Err: os.ErrDeadlineExceeded}, true, false},
		{"client still there", http.ErrBodyNotAllowed, false, false},
	}
	for _, page := range pageWriters() {
		for _, tt := range tests {
			t.Run(page.name+"/"+tt.name, func(t *testing.T) {
				b, sink := pageTestBouncer()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				rw := &lastStatusWriter{ResponseWriter: httptest.NewRecorder(), writeErr: tt.err, onWrite: func() {
					if tt.canceled {
						cancel()
					}
				}}
				page.write(b, rw, httptest.NewRequest(http.MethodGet, "http://example.com/", nil).WithContext(ctx), "PAGE")
				wantStatus, wantWarns := page.status, 1
				if tt.gone {
					wantStatus, wantWarns = statusClientClosedRequest, 0
				}
				if rw.status != wantStatus {
					t.Fatalf("status=%d want %d", rw.status, wantStatus)
				}
				if got := countLogLines(sink.String(), `"level":"WARN"`); got != wantWarns {
					t.Fatalf("WARN lines=%d want %d: %s", got, wantWarns, sink.String())
				}
			})
		}
	}
}

// readPageStart requests url, reads the first bytes of the page, and returns the function that makes the client leave.
func readPageStart(t *testing.T, url string, http2 bool) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: http2,
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	res, err := client.Do(req)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	if _, err := io.CopyN(io.Discard, res.Body, 1000); err != nil {
		cancel()
		t.Fatal(err)
	}
	return cancel
}

// TestPage_realServerClientLeavesMidPage proves net/http's own errors and context, over HTTP/1.1 and HTTP/2,
// lead to 499 when the client leaves in the middle of the page, and that an HTTP/1.1 writeTimeout does not.
func TestPage_realServerClientLeavesMidPage(t *testing.T) {
	const pageSize = 32 << 20
	tests := []struct {
		name         string
		http2        bool
		writeTimeout time.Duration
	}{
		{"http1", false, 0},
		{"http2", true, 0},
		{"http1 writeTimeout", false, 300 * time.Millisecond},
	}
	for _, page := range pageWriters() {
		for _, tt := range tests {
			t.Run(fmt.Sprintf("%s/%s", page.name, tt.name), func(t *testing.T) {
				t.Parallel()
				b, sink := pageTestBouncer()
				status := make(chan int, 1)
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
					w := &lastStatusWriter{ResponseWriter: rw}
					page.write(b, w, req, strings.Repeat("x", pageSize))
					status <- w.status
				}))
				srv.EnableHTTP2 = tt.http2
				srv.Config.WriteTimeout = tt.writeTimeout
				srv.StartTLS()
				defer srv.Close()

				leave := readPageStart(t, srv.URL, tt.http2)
				defer leave()
				wantStatus, wantWarns := page.status, 1
				if tt.writeTimeout == 0 {
					leave()
					wantStatus, wantWarns = statusClientClosedRequest, 0
				}
				select {
				case got := <-status:
					if got != wantStatus {
						t.Fatalf("status=%d want %d", got, wantStatus)
					}
				case <-time.After(20 * time.Second):
					t.Fatal("the page write did not end")
				}
				if got := countLogLines(sink.String(), `"level":"WARN"`); got != wantWarns {
					t.Fatalf("WARN lines=%d want %d: %s", got, wantWarns, sink.String())
				}
			})
		}
	}
}
