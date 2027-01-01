# Probe: forward a request body after the read deadline (2027-01-01)

Go 1.25.6 on Windows, `go run main.go`, and `yaegi main.go` (v0.16.1). Both print the same outcomes; under Yaegi the cut HTTP/2 origin got 0 bytes instead of 102400.

```text
h2=false cut
    cut: read=102400 fired=true err=read tcp ...: i/o timeout ctx=context canceled reset=<nil> nextRead=0,read tcp ...: i/o timeout
    proxy error: context canceled
    client status=502 proto=HTTP/1.1 after=350ms
    origin never finished
h2=false handoff
    handoff after 300ms expired=true ctx=<nil>
    client status=200 proto=HTTP/1.1 after=1.2s
    origin bytes=204800 err=<nil> (want 204800)
h2=false answer
    client status=403 proto=HTTP/1.1 after=350ms
h2=false bidi handoff
    echo1="m1" at 300ms echo2="m2" at 300ms
h2=true cut
    cut: read=102400 fired=true err=i/o timeout ctx=<nil> reset=<nil> nextRead=0,i/o timeout
    proxy error: i/o timeout
    client status=502 proto=HTTP/2.0 after=300ms
    origin bytes=102400 err=unexpected EOF (want 204800)
h2=true handoff
    handoff after 300ms expired=true ctx=<nil>
    client status=200 proto=HTTP/2.0 after=1.2s
    origin bytes=204800 err=<nil> (want 204800)
h2=true answer
    client status=403 proto=HTTP/2.0 after=300ms
h2=true bidi handoff
    echo1="m1" at 300ms echo2="m2" at 300ms
```

## Program

```go
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync"
	"time"
)

// handoff reads src on its own goroutine until limit or timeout. No select: the first signal wins.
type handoff struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	err    error
	stop   bool // no further read after the one in flight
	ended  bool // reader goroutine finished
	expired bool
	src    io.ReadCloser
}

func newHandoff(src io.ReadCloser, limit int, timeout time.Duration) *handoff {
	h := &handoff{src: src}
	h.cond = sync.NewCond(&h.mu)
	go func() {
		chunk := make([]byte, 32<<10)
		for {
			n, err := src.Read(chunk)
			h.mu.Lock()
			h.buf = append(h.buf, chunk[:n]...)
			h.err = err
			done := err != nil || h.stop || len(h.buf) > limit
			h.ended = done
			h.cond.Broadcast()
			h.mu.Unlock()
			if done {
				return
			}
		}
	}()
	t := time.AfterFunc(timeout, func() { h.mu.Lock(); h.expired = true; h.cond.Broadcast(); h.mu.Unlock() })
	h.mu.Lock()
	for !h.ended && !h.expired {
		h.cond.Wait()
	}
	h.stop = true
	h.mu.Unlock()
	t.Stop()
	return h
}

// Read serves what arrived, waits for the read in flight, then reads src directly.
func (h *handoff) Read(p []byte) (int, error) {
	h.mu.Lock()
	for len(h.buf) == 0 && !h.ended {
		h.cond.Wait()
	}
	if len(h.buf) > 0 {
		n := copy(p, h.buf)
		h.buf = h.buf[n:]
		h.mu.Unlock()
		return n, nil
	}
	err := h.err
	h.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return h.src.Read(p)
}
func (h *handoff) Close() error { return h.src.Close() }

func run(h2 bool, mode string) {
	got := make(chan string, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NewResponseController(w).EnableFullDuplex()
		b, err := io.ReadAll(r.Body)
		got <- fmt.Sprintf("origin bytes=%d err=%v", len(b), err)
		w.Write([]byte("ok"))
	}))
	defer origin.Close()
	u, _ := url.Parse(origin.URL)
	proxy := httputil.NewSingleHostReverseProxy(u)
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		fmt.Printf("    proxy error: %v\n", err)
		w.WriteHeader(502)
	}
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctrl := http.NewResponseController(w)
		switch mode {
		case "cut":
			timer := time.AfterFunc(300*time.Millisecond, func() { ctrl.SetReadDeadline(time.Now()) })
			var b bytes.Buffer
			_, err := b.ReadFrom(r.Body)
			fired := !timer.Stop()
			e2 := ctrl.SetReadDeadline(time.Time{})
			n, e3 := r.Body.Read(make([]byte, 100))
			fmt.Printf("    cut: read=%d fired=%v err=%v ctx=%v reset=%v nextRead=%d,%v\n", b.Len(), fired, err, r.Context().Err(), e2, n, e3)
			r.Body = struct{ io.Reader; io.Closer }{io.MultiReader(bytes.NewReader(b.Bytes()), r.Body), r.Body}
			// also detached from the canceled context
			r = r.WithContext(context.WithoutCancel(r.Context()))
			ctrl.EnableFullDuplex()
			proxy.ServeHTTP(w, r)
		case "handoff", "answer":
			s := time.Now()
			h := newHandoff(r.Body, 1<<20, 300*time.Millisecond)
			fmt.Printf("    handoff after %v expired=%v ctx=%v\n", time.Since(s).Round(10*time.Millisecond), h.expired, r.Context().Err())
			ctrl.EnableFullDuplex()
			r.Body = h
			if mode == "answer" {
				w.WriteHeader(403)
				return
			}
			proxy.ServeHTTP(w, r)
		}
	}))
	front.EnableHTTP2 = h2
	front.StartTLS()
	defer front.Close()
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: h2}
	pr, pw := io.Pipe()
	go func() {
		part := bytes.Repeat([]byte("x"), 100<<10)
		pw.Write(part)
		time.Sleep(1200 * time.Millisecond)
		pw.Write(part)
		pw.Close()
	}()
	req, _ := http.NewRequest("POST", front.URL, pr)
	s := time.Now()
	res, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		fmt.Printf("    client err=%v\n", err)
	} else {
		fmt.Printf("    client status=%d proto=%s after=%v\n", res.StatusCode, res.Proto, time.Since(s).Round(10*time.Millisecond))
		res.Body.Close()
	}
	if mode != "answer" {
		select {
		case g := <-got:
			fmt.Println("   ", g, "(want 204800)")
		case <-time.After(2 * time.Second):
			fmt.Println("    origin never finished")
		}
	}
}

// bidi: client sends one message, waits for its echo, sends the next (as gRPC streaming does).
func bidi(h2 bool) {
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := http.NewResponseController(w)
		c.EnableFullDuplex()
		w.WriteHeader(200)
		c.Flush()
		b := make([]byte, 64)
		for {
			n, err := r.Body.Read(b)
			if n > 0 {
				w.Write(b[:n])
				c.Flush()
			}
			if err != nil {
				return
			}
		}
	}))
	origin.Start()
	defer origin.Close()
	u, _ := url.Parse(origin.URL)
	proxy := httputil.NewSingleHostReverseProxy(u)
	proxy.FlushInterval = -1
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := newHandoff(r.Body, 1<<20, 300*time.Millisecond)
		http.NewResponseController(w).EnableFullDuplex()
		r.Body = h
		proxy.ServeHTTP(w, r)
	}))
	front.EnableHTTP2 = h2
	front.StartTLS()
	defer front.Close()
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: h2}
	pr, pw := io.Pipe()
	go pw.Write([]byte("m1"))
	req, _ := http.NewRequest("POST", front.URL, pr)
	s := time.Now()
	res, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		fmt.Println("    err", err)
		return
	}
	b := make([]byte, 16)
	n, _ := res.Body.Read(b)
	t1 := time.Since(s).Round(10 * time.Millisecond)
	pw.Write([]byte("m2"))
	m, _ := res.Body.Read(b[8:])
	fmt.Printf("    echo1=%q at %v echo2=%q at %v\n", b[:n], t1, b[8:8+m], time.Since(s).Round(10*time.Millisecond))
	pw.Close()
	res.Body.Close()
}

func main() {
	for _, h2 := range []bool{false, true} {
		for _, m := range []string{"cut", "handoff", "answer"} {
			fmt.Printf("h2=%v %s\n", h2, m)
			run(h2, m)
		}
		fmt.Printf("h2=%v bidi handoff\n", h2)
		bidi(h2)
	}
}
```
