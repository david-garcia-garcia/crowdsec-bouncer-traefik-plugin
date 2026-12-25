package answerwriter

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// deadlineRecorder is a client writer that records the order of the calls a Writer makes on it.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	calls     []string
	deadlines []time.Time
	writeErr  error
}

func newDeadlineRecorder() *deadlineRecorder {
	return &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
}

func (r *deadlineRecorder) WriteHeader(status int) {
	r.calls = append(r.calls, "header")
	r.ResponseRecorder.WriteHeader(status)
}

func (r *deadlineRecorder) Write(p []byte) (int, error) {
	r.calls = append(r.calls, "write")
	if r.writeErr != nil {
		return 0, r.writeErr
	}
	return r.ResponseRecorder.Write(p)
}

func (r *deadlineRecorder) FlushError() error {
	r.calls = append(r.calls, "flush")
	return nil
}

func (r *deadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	call := "set"
	if deadline.IsZero() {
		call = "clear"
	}
	r.calls = append(r.calls, call)
	r.deadlines = append(r.deadlines, deadline)
	return nil
}

func getRequest() *http.Request {
	return httptest.NewRequest(http.MethodGet, "/", nil)
}

// TestWriter_FlushesInsideTheDeadlineThenClears pins the order: the deadline is set after the status
// (a Traefik router writeTimeout sets its own on that call), and cleared only after the flush.
func TestWriter_FlushesInsideTheDeadlineThenClears(t *testing.T) {
	client := newDeadlineRecorder()
	answer := New(client, getRequest(), time.Minute)
	http.Error(answer, "blocked", http.StatusForbidden)
	if len(client.calls) != 0 {
		t.Fatalf("a small response was sent before Finish: %v", client.calls)
	}
	if failure := answer.Finish(); failure != nil {
		t.Fatalf("Finish() = %+v", failure)
	}
	if got := strings.Join(client.calls, " "); got != "header set write flush clear" {
		t.Fatalf("calls = %q", got)
	}
	if client.Code != http.StatusForbidden || client.Body.String() != "blocked\n" {
		t.Fatalf("got %d %q", client.Code, client.Body.String())
	}
}

// TestWriter_FailedWriteKeepsTheDeadline proves a failed response is neither flushed nor cleared, the
// caller sees ErrClientWrite, and a failure before the deadline is not an expiry.
func TestWriter_FailedWriteKeepsTheDeadline(t *testing.T) {
	client := newDeadlineRecorder()
	client.writeErr = errors.New("broken pipe")
	answer := New(client, getRequest(), time.Minute)
	page := make([]byte, heldBodyLimit+1)
	for i := range 2 {
		if _, err := answer.Write(page); !errors.Is(err, ErrClientWrite) {
			t.Fatalf("write %d: err = %v, want ErrClientWrite", i, err)
		}
	}
	failure := answer.Finish()
	if failure == nil || failure.Expired || failure.Err.Error() != "broken pipe" {
		t.Fatalf("Finish() = %+v", failure)
	}
	if got := strings.Join(client.calls, " "); got != "header set write" {
		t.Fatalf("calls = %q", got)
	}
}

// TestWriter_NothingWrittenSendsNothing covers a client that left during its upload.
func TestWriter_NothingWrittenSendsNothing(t *testing.T) {
	client := newDeadlineRecorder()
	if failure := New(client, getRequest(), time.Minute).Finish(); failure != nil || len(client.calls) != 0 {
		t.Fatalf("Finish() = %+v, calls = %v", failure, client.calls)
	}
}

// TestWriter_ShortestLimitWins compares the setting with the limits Traefik put on the request.
func TestWriter_ShortestLimitWins(t *testing.T) {
	cases := []struct {
		name       string
		router     time.Duration // context deadline from now; 0 = none
		entrypoint time.Duration // Server.WriteTimeout; 0 = none
		arrivedAgo time.Duration
		want       time.Duration // 0 = the deadline is left alone
	}{
		{name: "setting alone", want: time.Minute},
		{name: "shorter router limit", router: 10 * time.Second, want: 10 * time.Second},
		{name: "longer router limit", router: time.Hour, want: time.Minute},
		{name: "passed router limit", router: -time.Second, want: time.Minute},
		{name: "shorter entrypoint limit counts from arrival", entrypoint: 30 * time.Second, arrivedAgo: 10 * time.Second, want: 20 * time.Second},
		{name: "longer entrypoint limit", entrypoint: time.Hour, want: time.Minute},
		{name: "passed entrypoint limit is left alone", entrypoint: 5 * time.Second, arrivedAgo: 10 * time.Second},
		{name: "router limit replaces the entrypoint one", router: 40 * time.Second, entrypoint: 5 * time.Second, want: 40 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.WithValue(context.Background(), http.ServerContextKey, &http.Server{WriteTimeout: tc.entrypoint}) //nolint:gosec // G112 the server never listens
			if tc.router != 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(tc.router))
				defer cancel()
			}
			client := newDeadlineRecorder()
			answer := New(client, getRequest().WithContext(ctx), time.Minute)
			answer.arrived = time.Now().Add(-tc.arrivedAgo)
			answer.WriteHeader(http.StatusForbidden)
			if failure := answer.Finish(); failure != nil {
				t.Fatal(failure.Err)
			}
			if tc.want == 0 {
				if len(client.deadlines) != 0 {
					t.Fatalf("deadlines = %v, want none", client.deadlines)
				}
				return
			}
			if off := time.Until(client.deadlines[0]) - tc.want; off > 0 || off < -5*time.Second {
				t.Fatalf("deadline is %v from the want of %v", off, tc.want)
			}
		})
	}
}

// TestWriter_ContentLength proves the flush does not turn a small response into a chunked one, on a real server.
func TestWriter_ContentLength(t *testing.T) {
	cases := []struct {
		name   string
		method string
		answer func(http.ResponseWriter)
		want   int64 // -1 = chunked or unknown
	}{
		{"small page", http.MethodGet, func(rw http.ResponseWriter) { http.Error(rw, "blocked", http.StatusForbidden) }, 8},
		{"status only", http.MethodGet, func(rw http.ResponseWriter) { rw.WriteHeader(http.StatusForbidden) }, 0},
		{"own length is kept", http.MethodGet, func(rw http.ResponseWriter) {
			rw.Header().Set("Content-Length", "5000")
			_, _ = rw.Write(make([]byte, 5000))
		}, 5000},
		{"large page", http.MethodGet, func(rw http.ResponseWriter) { _, _ = rw.Write(make([]byte, 5000)) }, -1},
		{"HEAD without a body", http.MethodHead, func(rw http.ResponseWriter) { rw.WriteHeader(http.StatusForbidden) }, -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				answer := New(rw, req, time.Minute)
				tc.answer(answer)
				if failure := answer.Finish(); failure != nil {
					t.Errorf("Finish() = %+v", failure)
				}
			}))
			defer srv.Close()
			req, _ := http.NewRequest(tc.method, srv.URL, nil)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				t.Fatal(err)
			}
			if resp.ContentLength != tc.want {
				t.Fatalf("Content-Length = %d, want %d", resp.ContentLength, tc.want)
			}
		})
	}
}

// TestWriter_NoDeadlineSupport writes the response as it is when the client writer has no deadline.
func TestWriter_NoDeadlineSupport(t *testing.T) {
	client := httptest.NewRecorder()
	answer := New(client, getRequest(), time.Minute)
	http.Error(answer, "blocked", http.StatusForbidden)
	if failure := answer.Finish(); failure != nil {
		t.Fatalf("Finish() = %+v", failure)
	}
	if client.Code != http.StatusForbidden || client.Body.String() != "blocked\n" {
		t.Fatalf("got %d %q", client.Code, client.Body.String())
	}
}

// TestController_ReachesTheClientWriter proves a request-body deadline still reaches the client connection.
func TestController_ReachesTheClientWriter(t *testing.T) {
	client := newDeadlineRecorder()
	for _, rw := range []http.ResponseWriter{client, New(client, getRequest(), time.Minute)} {
		if err := Controller(rw).SetWriteDeadline(time.Now()); err != nil {
			t.Fatalf("%T: %v", rw, err)
		}
	}
}

// TestWriter_HTTP2ClosedWindowSmallPage keeps the stream window at 0: even a few bytes cannot leave, and
// only the flush inside the deadline ends the request.
func TestWriter_HTTP2ClosedWindowSmallPage(t *testing.T) {
	const timeout = 300 * time.Millisecond
	ended := make(chan *Failure, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		answer := New(rw, req, timeout)
		http.Error(answer, "blocked", http.StatusForbidden)
		ended <- answer.Finish()
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	conn := http2ClosedWindowRequest(t, srv.Listener.Addr().String())
	defer func() { _ = conn.Close() }()

	select {
	case failure := <-ended:
		if failure == nil || !failure.Expired || failure.Allowed != timeout {
			t.Fatalf("Finish() = %+v, want an expired deadline of %v", failure, timeout)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the request is still held after its deadline")
	}
}

// http2ClosedWindowRequest sends one GET over HTTP/2 with an initial stream window of 0.
func http2ClosedWindowRequest(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	const settings, headers, endStreamAndHeaders = 4, 1, 5
	frame := func(kind, flags byte, stream uint32, payload []byte) []byte {
		head := binary.BigEndian.AppendUint32(nil, uint32(len(payload)))[1:] //nolint:gosec // G115 a few bytes
		head = append(head, kind, flags)
		return append(binary.BigEndian.AppendUint32(head, stream), payload...)
	}
	request := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	request = append(request, frame(settings, 0, 0, []byte{0, 4, 0, 0, 0, 0})...)
	// Static table entries for GET, / and https, then the literal authority "x".
	request = append(request, frame(headers, endStreamAndHeaders, 1, []byte{0x82, 0x84, 0x87, 0x01, 0x01, 'x'})...)
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	return conn
}
