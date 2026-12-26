package wafhop

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// endlessBody counts what is read from a body that never ends.
type endlessBody struct {
	read   int
	closed bool
}

func (e *endlessBody) Read(p []byte) (int, error) {
	e.read += len(p)
	return len(p), nil
}

func (e *endlessBody) Close() error {
	e.closed = true
	return nil
}

func TestReadResponseBody_cap(t *testing.T) {
	tests := []struct {
		name    string
		size    int
		wantErr error
	}{
		{name: "empty", size: 0},
		{name: "at the cap", size: ResponseBodyLimit},
		{name: "one byte over", size: ResponseBodyLimit + 1, wantErr: ErrResponseTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body, err := ReadResponseBody(&http.Response{Body: io.NopCloser(strings.NewReader(strings.Repeat("x", tt.size)))})
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err=%v want %v", err, tt.wantErr)
			}
			if tt.wantErr == nil && len(body) != tt.size {
				t.Fatalf("read %d bytes want %d", len(body), tt.size)
			}
		})
	}
}

// A body the WAF breaks or stalls is a read error, never a short page, and never looks like a client that left.
func TestReadResponseBody_incompleteBodyIsAnError(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte("part"))
		_ = http.NewResponseController(rw).Flush()
		if r.URL.Path == "/stall" {
			<-r.Context().Done()
			return
		}
		panic(http.ErrAbortHandler)
	}))
	defer backend.Close()
	client := &http.Client{Timeout: 300 * time.Millisecond}
	isCut := func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) }
	isTimeout := func(err error) bool {
		var netErr net.Error
		return errors.As(err, &netErr) && netErr.Timeout()
	}
	for path, isWant := range map[string]func(error) bool{"/cut": isCut, "/stall": isTimeout} {
		req, _ := http.NewRequest(http.MethodGet, backend.URL+path, nil)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := ReadResponseBody(res)
		ReleaseResponse(res)
		if body != nil || !isWant(err) {
			t.Fatalf("%s: body=%q err=%v want no body and the read error of that failure", path, body, err)
		}
		if IsInboundCanceled(httptest.NewRequest(http.MethodGet, "/", nil), err) {
			t.Fatalf("%s: a WAF failure must not look like a client that left", path)
		}
	}
}

func TestReleaseResponse_boundedDrainThenClose(t *testing.T) {
	body := &endlessBody{}
	ReleaseResponse(&http.Response{Body: body})
	if !body.closed {
		t.Fatal("body must be closed")
	}
	if body.read > responseDrainLimit {
		t.Fatalf("drained %d bytes, want at most %d", body.read, responseDrainLimit)
	}
}
