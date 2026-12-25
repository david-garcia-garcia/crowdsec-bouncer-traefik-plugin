package answerwriter

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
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

// TestWriter_FlushesInsideTheDeadlineThenClears pins the order: the deadline is set after the status
// (a Traefik router writeTimeout sets its own on that call), and cleared only after the flush.
func TestWriter_FlushesInsideTheDeadlineThenClears(t *testing.T) {
	client := newDeadlineRecorder()
	answer := New(client, time.Minute)
	http.Error(answer, "blocked", http.StatusForbidden)
	if cut := answer.Finish(); cut != "" {
		t.Fatalf("Finish() = %q", cut)
	}
	if got := strings.Join(client.calls, " "); got != "header set write flush clear" {
		t.Fatalf("calls = %q", got)
	}
	if client.Code != http.StatusForbidden || client.Body.String() != "blocked\n" {
		t.Fatalf("got %d %q", client.Code, client.Body.String())
	}
}

// TestWriter_FailedWriteKeepsTheDeadline proves a failed response is neither flushed nor cleared, the
// caller goes on without an error, and a failure before the deadline is a client that left.
func TestWriter_FailedWriteKeepsTheDeadline(t *testing.T) {
	client := newDeadlineRecorder()
	client.writeErr = errors.New("broken pipe")
	answer := New(client, time.Minute)
	page := make([]byte, 5000)
	for i := range 2 {
		if n, err := answer.Write(page); n != len(page) || err != nil {
			t.Fatalf("write %d = %d, %v", i, n, err)
		}
	}
	if cut := answer.Finish(); cut != CutClosed {
		t.Fatalf("Finish() = %q, want %q", cut, CutClosed)
	}
	if got := strings.Join(client.calls, " "); got != "header set write" {
		t.Fatalf("calls = %q", got)
	}
}

// TestWriter_NothingWrittenSendsNothing covers a client that left during its upload.
func TestWriter_NothingWrittenSendsNothing(t *testing.T) {
	client := newDeadlineRecorder()
	if cut := New(client, time.Minute).Finish(); cut != "" || len(client.calls) != 0 {
		t.Fatalf("Finish() = %q, calls = %v", cut, client.calls)
	}
}

// TestWriter_NoDeadlineSupport writes the response as it is when the client writer has no deadline.
func TestWriter_NoDeadlineSupport(t *testing.T) {
	client := httptest.NewRecorder()
	answer := New(client, time.Minute)
	http.Error(answer, "blocked", http.StatusForbidden)
	if cut := answer.Finish(); cut != "" {
		t.Fatalf("Finish() = %q", cut)
	}
	if client.Code != http.StatusForbidden || client.Body.String() != "blocked\n" {
		t.Fatalf("got %d %q", client.Code, client.Body.String())
	}
}

// TestController_ReachesTheClientWriter proves a request-body deadline still reaches the client connection.
func TestController_ReachesTheClientWriter(t *testing.T) {
	client := newDeadlineRecorder()
	for _, rw := range []http.ResponseWriter{client, New(client, time.Minute)} {
		if err := Controller(rw).SetWriteDeadline(time.Now()); err != nil {
			t.Fatalf("%T: %v", rw, err)
		}
	}
}

// TestWriter_HTTP2ClosedWindowSmallPage keeps the stream window at 0: even a few bytes cannot leave, and
// only the flush inside the deadline ends the request.
func TestWriter_HTTP2ClosedWindowSmallPage(t *testing.T) {
	const timeout = 300 * time.Millisecond
	ended := make(chan string, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		answer := New(rw, timeout)
		http.Error(answer, "blocked", http.StatusForbidden)
		ended <- answer.Finish()
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	conn := http2ClosedWindowRequest(t, srv.Listener.Addr().String())
	defer func() { _ = conn.Close() }()

	select {
	case cut := <-ended:
		if cut != CutTimeout {
			t.Fatalf("Finish() = %q, want %q", cut, CutTimeout)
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
