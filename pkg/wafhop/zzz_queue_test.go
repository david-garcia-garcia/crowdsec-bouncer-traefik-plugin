package wafhop

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The wait counts towards the client's timeout, and a call that times out in the line is a WAF failure,
// not a client that left.
func TestQueue_waitCountsTowardsTheTimeout(t *testing.T) {
	calls := 0
	waf := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		calls++
		<-r.Context().Done()
	}))
	defer waf.Close()
	queue := NewQueue(true, 1)
	queue <- struct{}{}
	send := func() (time.Duration, error) {
		req, _ := http.NewRequest(http.MethodGet, waf.URL, nil)
		started := time.Now()
		resp, err := queue.Do(context.Background(), &http.Client{Timeout: 300 * time.Millisecond}, req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return time.Since(started), err
	}
	if _, err := send(); !isTimeout(err) || calls != 0 {
		t.Fatalf("full line: err=%v calls=%d want a timeout and no call", err, calls)
	}
	time.AfterFunc(200*time.Millisecond, func() { <-queue })
	if took, err := send(); !isTimeout(err) || took > 450*time.Millisecond {
		t.Fatalf("err=%v after %v want a timeout after about 300ms", err, took)
	}
	if len(queue) != 0 {
		t.Fatalf("places taken=%d want 0", len(queue))
	}
}

// isTimeout reports a timeout. On Go 1.22, the http.Client timeout does not match context.DeadlineExceeded.
func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
