// Package connectiontest holds test backends: one that counts the TCP connections and the calls in progress
// of a leg, and servers that also speak HTTP/2 without TLS, as the WAF legs require.
// Only tests import it.
package connectiontest

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// MaxConnections is the cap to configure on the leg under test.
const MaxConnections = 4

const (
	bursts     = 3
	burstCalls = 32
)

// Backend is an HTTP backend that counts the connections opened to it.
type Backend struct {
	Server *httptest.Server
	opened atomic.Int64
	active atomic.Int64
	peak   atomic.Int64
}

// New answers every request with a 200 and body after a short wait, so the calls of a burst overlap.
func New(t *testing.T, body string) *Backend {
	t.Helper()
	backend := &Backend{}
	backend.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		active := backend.active.Add(1)
		for {
			peak := backend.peak.Load()
			if active <= peak || backend.peak.CompareAndSwap(peak, active) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
		backend.active.Add(-1)
		_, _ = rw.Write([]byte(body))
	}))
	backend.Server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			backend.opened.Add(1)
		}
	}
	Start(backend.Server)
	t.Cleanup(backend.Server.Close)
	return backend
}

// NewServer is httptest.NewServer that also accepts HTTP/2 without TLS.
func NewServer(handler http.Handler) *httptest.Server {
	srv := httptest.NewUnstartedServer(handler)
	Start(srv)
	return srv
}

// Start starts an unstarted server that accepts HTTP/1.1 and HTTP/2 without TLS.
func Start(srv *httptest.Server) {
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetHTTP1(true)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
}

// Host is the host:port of the backend.
func (b *Backend) Host() string {
	return strings.TrimPrefix(b.Server.URL, "http://")
}

// AssertReuse runs bursts of calls well over MaxConnections. The backend must see at most that many
// connections: more means calls ran over the cap, or connections were closed after a burst and dialed
// again for the next one. It must also see at most that many calls at once: one HTTP/2 connection can
// carry many calls, so the connection count alone does not prove the cap.
func (b *Backend) AssertReuse(t *testing.T, call func() error) {
	t.Helper()
	for range bursts {
		errs := make(chan error, burstCalls)
		for range burstCalls {
			go func() { errs <- call() }()
		}
		for range burstCalls {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
	}
	if opened := b.opened.Load(); opened > MaxConnections {
		t.Fatalf("%d connections opened for %d bursts of %d calls, want at most %d", opened, bursts, burstCalls, MaxConnections)
	}
	if peak := b.peak.Load(); peak > MaxConnections {
		t.Fatalf("%d calls in progress at once, want at most %d", peak, MaxConnections)
	}
}
