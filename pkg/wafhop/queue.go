package wafhop

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// Queue is the line for one WAF's connections: a place per connection. A nil Queue has no line of its own:
// calls wait for a connection in the http.Transport. appsecQueueEnabled and modsecQueueEnabled turn it on.
// Under Yaegi v1, goroutines share the cases of a select statement, so with two Queues a call can take a place
// in the other one and wait forever to free its own.
type Queue chan struct{}

// NewQueue returns a Queue with one place per connection, or nil when it is not enabled.
func NewQueue(enabled bool, maxConnections int) Queue {
	if !enabled || maxConnections <= 0 {
		return nil
	}
	return make(Queue, maxConnections)
}

// Do sends wafReq with client once a place is free, and frees the place when the WAF answers.
// It returns inbound's error when the client leaves the line: the WAF never sees that call. Once sent, the
// call does not depend on inbound: over HTTP/1.1, cutting it would close the connection and hold a local
// port in TIME_WAIT. The wait counts towards client.Timeout.
func (q Queue) Do(inbound context.Context, client *http.Client, wafReq *http.Request) (*http.Response, error) {
	if q == nil {
		return client.Do(wafReq) //nolint:gosec // G704 the WAF URL comes from the operator configuration
	}
	select {
	case q <- struct{}{}:
	default:
		remaining, err := q.wait(inbound, client.Timeout)
		if err != nil {
			return nil, err
		}
		timed := *client
		timed.Timeout = remaining
		client = &timed
	}
	defer func() { <-q }()
	return client.Do(wafReq) //nolint:gosec // G704 the WAF URL comes from the operator configuration
}

// wait takes a place within timeout and returns what is left of it.
func (q Queue) wait(inbound context.Context, timeout time.Duration) (time.Duration, error) {
	deadline := time.Now().Add(timeout)
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case q <- struct{}{}:
	case <-inbound.Done():
		return 0, inbound.Err()
	case <-timer.C:
		return 0, fmt.Errorf("waiting for a WAF connection: %w", context.DeadlineExceeded)
	}
	// Both can be ready at once: a client that already left still gives its place back.
	if err := inbound.Err(); err != nil {
		<-q
		return 0, err
	}
	remaining := time.Until(deadline)
	if remaining < time.Millisecond {
		remaining = time.Millisecond // 0 would mean no timeout
	}
	return remaining, nil
}
