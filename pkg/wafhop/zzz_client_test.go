package wafhop_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/connectiontest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/wafhop"
)

// get makes one GET through client.
func get(client *wafhop.Client, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return client.Do(req)
}

// TestClient_usesHTTP2 proves the WAF call is HTTP/2 without TLS, and that a WAF that only speaks
// HTTP/1.1 is an error: there is no fallback.
func TestClient_usesHTTP2(t *testing.T) {
	proto := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, strconv.Itoa(r.ProtoMajor)) })
	client := wafhop.NewClient(&http.Transport{}, 5*time.Second, 1, nil)
	both := connectiontest.NewServer(proto)
	defer both.Close()
	res, err := get(client, both.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(body) != "2" {
		t.Fatalf("HTTP major version=%q want 2", body)
	}
	onlyHTTP1 := httptest.NewServer(proto)
	defer onlyHTTP1.Close()
	if res, err := get(client, onlyHTTP1.URL); err == nil {
		_ = res.Body.Close()
		t.Fatal("an HTTP/1.1 WAF must be an error")
	}
}

// holdingServer is a WAF that holds each request until release is closed, and counts requests and connections.
type holdingServer struct {
	*httptest.Server
	hits, opened atomic.Int32
	release      chan struct{}
}

func newHoldingServer(t *testing.T) *holdingServer {
	t.Helper()
	held := &holdingServer{release: make(chan struct{})}
	held.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		held.hits.Add(1)
		<-held.release
	}))
	held.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			held.opened.Add(1)
		}
	}
	connectiontest.Start(held.Server)
	t.Cleanup(held.Close)
	return held
}

// start makes calls GETs at once, waits until the WAF holds them all, and returns a func that waits for them.
func (s *holdingServer) start(t *testing.T, client *wafhop.Client, calls int32) func() {
	t.Helper()
	want := s.hits.Load() + calls
	done := make(chan error, calls)
	for range calls {
		go func() {
			res, err := get(client, s.URL)
			if err == nil {
				err = res.Body.Close()
			}
			done <- err
		}()
	}
	for deadline := time.Now().Add(5 * time.Second); s.hits.Load() < want; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("WAF calls=%d want %d", s.hits.Load(), want)
		}
	}
	return func() {
		for range calls {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}
}

// TestClient_waitEndsWithoutCallingTheWAF proves a call that waits for a slot ends with its context, or with
// the client timeout, without reaching the WAF, and that the slot is free once the WAF answers.
func TestClient_waitEndsWithoutCallingTheWAF(t *testing.T) {
	srv := newHoldingServer(t)
	client := wafhop.NewClient(&http.Transport{}, time.Second, 1, nil)
	wait := srv.start(t, client, 1)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	waiting, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, strings.NewReader("x"))
	res, err := client.Do(waiting)
	if err == nil {
		_ = res.Body.Close()
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("client left: err=%v want context.Canceled", err)
	}
	if srv.hits.Load() != 1 {
		t.Fatalf("WAF calls=%d want 1", srv.hits.Load())
	}
	close(srv.release)
	wait()
	res, err = get(client, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
}

// TestClient_timeoutCoversTheWait proves the timeout starts before the wait for a slot.
func TestClient_timeoutCoversTheWait(t *testing.T) {
	srv := newHoldingServer(t)
	defer close(srv.release)
	client := wafhop.NewClient(&http.Transport{}, 100*time.Millisecond, 1, nil)
	errs := make(chan error, 2)
	start := time.Now()
	for range 2 {
		go func() {
			res, err := get(client, srv.URL)
			if err == nil {
				_ = res.Body.Close()
			}
			errs <- err
		}()
	}
	for range 2 {
		if err := <-errs; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err=%v want context.DeadlineExceeded", err)
		}
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("both calls took %v, want about 100ms", took)
	}
}

// TestClient_oneConnectionPerCall proves calls in progress together use a connection each, and that calls
// one after another reuse one: nginx serves a connection with one worker process.
func TestClient_oneConnectionPerCall(t *testing.T) {
	srv := newHoldingServer(t)
	client := wafhop.NewClient(&http.Transport{}, 5*time.Second, 3, nil)
	wait := srv.start(t, client, 3)
	if srv.opened.Load() != 3 {
		t.Fatalf("connections=%d want 3 for 3 calls in progress", srv.opened.Load())
	}
	close(srv.release)
	wait()
	for range 5 {
		res, err := get(client, srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
	}
	if srv.opened.Load() != 3 {
		t.Fatalf("connections=%d want 3: later calls reuse them", srv.opened.Load())
	}
}
