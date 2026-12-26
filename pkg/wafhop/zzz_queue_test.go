package wafhop

import (
	"context"
	"errors"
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
	queue := NewQueue(1)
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
	if _, err := send(); !errors.Is(err, context.DeadlineExceeded) || calls != 0 {
		t.Fatalf("full line: err=%v calls=%d want deadline exceeded and no call", err, calls)
	}
	time.AfterFunc(200*time.Millisecond, func() { <-queue })
	if took, err := send(); !errors.Is(err, context.DeadlineExceeded) || took > 450*time.Millisecond {
		t.Fatalf("err=%v after %v want deadline exceeded after about 300ms", err, took)
	}
	if len(queue) != 0 {
		t.Fatalf("places taken=%d want 0", len(queue))
	}
}
