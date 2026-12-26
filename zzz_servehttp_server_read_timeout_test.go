package crowdsec_bouncer_traefik_plugin

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
)

// TestServeHTTP_uploadCutByServerReadTimeoutIsAnError covers issue #297 through a real net/http server:
// the client of an upload cut by the entry point readTimeout is still there and reads the answer, so it
// must be an error status with its own verdict, never the empty 200 net/http sends for no status.
func TestServeHTTP_uploadCutByServerReadTimeoutIsAnError(t *testing.T) {
	const (
		partialLength  = "Content-Length: 10\r\n\r\na"
		partialChunked = "Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n"
		timeoutVerdict = "a=error,r=server-read-timeout"
	)
	for _, leg := range []string{"appsec", "modsec"} {
		t.Run(leg, func(t *testing.T) {
			front, wafHits, originHits := newReadTimeoutFront(t, leg)
			for _, tc := range []struct {
				name        string
				answer      func() *http.Response
				wantStatus  int
				wantVerdict string
			}{
				{"HTTP/1.1 Content-Length", func() *http.Response { return partialHTTP1Upload(t, front, partialLength, false) }, 499, timeoutVerdict},
				{"HTTP/1.1 chunked", func() *http.Response { return partialHTTP1Upload(t, front, partialChunked, false) }, 499, timeoutVerdict},
				{"HTTP/1.1 client half-close", func() *http.Response { return partialHTTP1Upload(t, front, partialLength, true) }, 499, "a=error,r=client-disconnected"},
				{"HTTP/2", func() *http.Response { return partialHTTP2Upload(t, front) }, http.StatusBadRequest, timeoutVerdict},
			} {
				t.Run(tc.name, func(t *testing.T) {
					resp := tc.answer()
					if resp.StatusCode != tc.wantStatus {
						t.Fatalf("status=%d want %d", resp.StatusCode, tc.wantStatus)
					}
					if got := resp.Header.Get("X-Remediation"); got != tc.wantVerdict {
						t.Fatalf("X-Remediation=%q want %q", got, tc.wantVerdict)
					}
				})
			}
			if wafHits.Load() != 0 || originHits.Load() != 0 {
				t.Fatalf("waf=%d origin=%d calls, want 0", wafHits.Load(), originHits.Load())
			}
		})
	}
}

// readTimeoutFront is the plugin served over plain HTTP/1.1 and over TLS with HTTP/2.
type readTimeoutFront struct {
	plain *httptest.Server
	http2 *httptest.Server
}

// newReadTimeoutFront serves the plugin with one WAF leg behind servers with a 300 ms read timeout.
func newReadTimeoutFront(t *testing.T, leg string) (front readTimeoutFront, wafHits, originHits *atomic.Int64) {
	t.Helper()
	reclaim.ResetForTestWith(0)
	t.Cleanup(func() { reclaim.ResetForTest() })
	wafHits, originHits = &atomic.Int64{}, &atomic.Int64{}
	waf := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { wafHits.Add(1) }))
	t.Cleanup(waf.Close)

	cfg := CreateConfig()
	cfg.BouncerEnabled = true
	cfg.LapiEnabled = false
	cfg.LogLevel = "ERROR"
	cfg.BouncerRemediationHeadersCustomName = "X-Remediation"
	if leg == "appsec" {
		cfg.AppsecEnabled = true
		cfg.AppsecHost = strings.TrimPrefix(waf.URL, "http://")
		cfg.AppsecKey = "test-key"
		cfg.BouncerAppsecFailureAction = configuration.FailureActionPassthrough
	} else {
		cfg.ModsecEnabled = true
		cfg.ModsecURL = waf.URL
	}
	origin := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { originHits.Add(1) })
	handler, err := New(context.Background(), origin, cfg, "server-read-timeout-"+leg)
	if err != nil {
		t.Fatal(err)
	}

	start := func(http2 bool) *httptest.Server {
		srv := httptest.NewUnstartedServer(handler)
		srv.Config.ReadTimeout = 300 * time.Millisecond
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		if http2 {
			srv.EnableHTTP2 = true
			srv.StartTLS()
		} else {
			srv.Start()
		}
		t.Cleanup(srv.Close)
		return srv
	}
	return readTimeoutFront{plain: start(false), http2: start(true)}, wafHits, originHits
}

// partialHTTP1Upload sends an upload that never completes and returns the answer the client reads.
// halfClose ends the client's sending side; the client can still read.
func partialHTTP1Upload(t *testing.T, front readTimeoutFront, headersAndBody string, halfClose bool) *http.Response {
	t.Helper()
	conn, err := net.Dial("tcp", front.plain.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err = fmt.Fprintf(conn, "POST /upload HTTP/1.1\r\nHost: example.com\r\n%s", headersAndBody); err != nil {
		t.Fatal(err)
	}
	if tcpConn, ok := conn.(*net.TCPConn); ok && halfClose {
		_ = tcpConn.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp
}

// partialHTTP2Upload is partialHTTP1Upload over HTTP/2.
func partialHTTP2Upload(t *testing.T, front readTimeoutFront) *http.Response {
	t.Helper()
	bodyReader, bodyWriter := io.Pipe()
	t.Cleanup(func() { _ = bodyWriter.Close() })
	go func() { _, _ = bodyWriter.Write([]byte("a")) }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, front.http2.URL+"/upload", bodyReader)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = 10
	resp, err := front.http2.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("answer over HTTP/%d, want HTTP/2", resp.ProtoMajor)
	}
	return resp
}
