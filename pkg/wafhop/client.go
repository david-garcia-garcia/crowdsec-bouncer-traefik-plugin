package wafhop

import (
	"context"
	"crypto/tls"
	"net/http"
	"slices"
	"sync"
	"time"
)

// Client is the HTTP client of one WAF leg: HTTP/2 only, with at most maxCalls calls in progress and a
// connection for each. Build it with NewClient.
//
// HTTP/2 lets a client that leaves end its own call and keep the connection. Over HTTP/1.1 the same cancel
// closes the connection, which costs a local port. An http:// WAF must accept HTTP/2 without TLS (prior
// knowledge) and an https:// WAF must offer it in the TLS handshake; there is no HTTP/1.1 fallback.
//
// Each call in progress has a connection of its own, kept for the next call. HTTP/2 could send every call
// over one connection, but nginx serves a connection with one worker process, so one CPU core would inspect
// everything. It would also leave the calls unbounded: MaxConnsPerHost counts connections, not calls.
//
// It is not an http.RoundTripper on purpose: Yaegi v2 retains the memory of every request whose
// http.Client calls an interpreted RoundTripper. Here only compiled net/http code runs under http.Client.
type Client struct {
	base          *http.Transport
	timeout       time.Duration
	checkRedirect func(*http.Request, []*http.Request) error
	slots         chan struct{}

	mu sync.Mutex
	// free holds the transports without a call, one connection each. The last one used is taken first, so
	// the connections that the load does not need reach their idle timeout.
	free []*http.Transport
}

// NewClient returns a Client that dials with base. timeout covers the wait for a slot, the call, and reading
// the response body. A nil checkRedirect follows redirects, as http.Client does.
func NewClient(base *http.Transport, timeout time.Duration, maxCalls int, checkRedirect func(*http.Request, []*http.Request) error) *Client {
	if base.TLSClientConfig == nil {
		base.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	base.Protocols = new(http.Protocols)
	base.Protocols.SetHTTP2(true)
	base.Protocols.SetUnencryptedHTTP2(true)
	return &Client{base: base, timeout: timeout, checkRedirect: checkRedirect, slots: make(chan struct{}, maxCalls)}
}

// Do waits for a free slot, then makes the call. The wait ends with the request's context or the timeout,
// and a call that ends while it waits never reaches the WAF. The slot is free again once the WAF answers;
// the caller closes the response body, as with http.Client.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	timeout, err := c.acquire(req.Context())
	if err != nil {
		return nil, err
	}
	conn := c.take()
	defer c.release(conn)
	client := &http.Client{Transport: conn, Timeout: timeout, CheckRedirect: c.checkRedirect}
	return client.Do(req) //nolint:gosec // G704 the WAF URL comes from the operator configuration
}

// acquire takes a slot and returns what is left of the timeout.
func (c *Client) acquire(ctx context.Context) (time.Duration, error) {
	select {
	case c.slots <- struct{}{}:
		return c.timeout, nil
	default:
	}
	start := time.Now()
	timer := time.NewTimer(c.timeout)
	defer timer.Stop()
	select {
	case c.slots <- struct{}{}:
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-timer.C:
		return 0, context.DeadlineExceeded
	}
	left := c.timeout - time.Since(start)
	// More than one case can be ready: do not call the WAF for a client that already left. A timeout of 0
	// would mean no timeout for http.Client.
	if err := ctx.Err(); err != nil {
		<-c.slots
		return 0, err
	}
	if left <= 0 {
		<-c.slots
		return 0, context.DeadlineExceeded
	}
	return left, nil
}

// take returns the transport for one call. The caller holds a slot.
func (c *Client) take() *http.Transport {
	c.mu.Lock()
	defer c.mu.Unlock()
	last := len(c.free) - 1
	if last < 0 {
		conn := c.base.Clone()
		// Clone shares the ALPN list, and the first call of each clone appends to it.
		conn.TLSClientConfig.NextProtos = slices.Clone(conn.TLSClientConfig.NextProtos)
		return conn
	}
	conn := c.free[last]
	c.free = c.free[:last]
	return conn
}

// release gives back the transport of an answered call, then its slot.
func (c *Client) release(conn *http.Transport) {
	c.mu.Lock()
	c.free = append(c.free, conn)
	c.mu.Unlock()
	<-c.slots
}

// CloseIdleConnections closes the idle WAF connections.
func (c *Client) CloseIdleConnections() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, conn := range c.free {
		conn.CloseIdleConnections()
	}
}
