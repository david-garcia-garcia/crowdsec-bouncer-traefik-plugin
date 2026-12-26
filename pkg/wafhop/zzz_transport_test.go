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

// TestTransport_usesHTTP2 proves the WAF call is HTTP/2 without TLS, and that a WAF that only speaks
// HTTP/1.1 is an error: there is no fallback.
func TestTransport_usesHTTP2(t *testing.T) {
	proto := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, strconv.Itoa(r.ProtoMajor)) })
	client := &http.Client{Transport: wafhop.NewTransport(&http.Transport{}, 1), Timeout: 5 * time.Second}
	both := connectiontest.NewServer(proto)
	defer both.Close()
	res, err := client.Get(both.URL)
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
	if res, err := client.Get(onlyHTTP1.URL); err == nil {
		_ = res.Body.Close()
		t.Fatal("an HTTP/1.1 WAF must be an error")
	}
}

// TestTransport_waitEndsWithTheContext proves a call that waits for a slot ends with its context without
// reaching the WAF, and that closing the response that held the slot lets the next call through.
func TestTransport_waitEndsWithTheContext(t *testing.T) {
	var hits atomic.Int32
	srv := connectiontest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	client := &http.Client{Transport: wafhop.NewTransport(&http.Transport{}, 1), Timeout: 5 * time.Second}
	holder, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	waiting, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, strings.NewReader("x"))
	res, err := client.Do(waiting)
	if err == nil {
		_ = res.Body.Close()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err=%v want context.DeadlineExceeded", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("WAF calls=%d want 1", hits.Load())
	}
	// A second Close must not free a slot twice.
	_ = holder.Body.Close()
	_ = holder.Body.Close()
	for range 2 {
		next, err := client.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = next.Body.Close()
	}
}

// TestTransport_oneConnectionPerCall proves calls in progress together use a connection each, and that calls
// one after another reuse one: nginx serves a connection with one worker process.
func TestTransport_oneConnectionPerCall(t *testing.T) {
	var opened atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			opened.Add(1)
		}
	}
	connectiontest.Start(srv)
	defer srv.Close()
	client := &http.Client{Transport: wafhop.NewTransport(&http.Transport{}, 3), Timeout: 5 * time.Second}
	get := func() *http.Response {
		res, err := client.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	for range 5 {
		_ = get().Body.Close()
	}
	if opened.Load() != 1 {
		t.Fatalf("connections=%d want 1 for calls one after another", opened.Load())
	}
	// An open response body keeps its call in progress.
	for range 3 {
		defer func(res *http.Response) { _ = res.Body.Close() }(get())
	}
	if opened.Load() != 3 {
		t.Fatalf("connections=%d want 3 for 3 calls in progress", opened.Load())
	}
}
