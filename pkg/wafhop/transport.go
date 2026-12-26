package wafhop

import (
	"crypto/tls"
	"io"
	"net/http"
	"slices"
	"sync"
)

// NewTransport is the HTTP transport of one WAF leg: HTTP/2 only, with at most maxCalls calls in progress.
//
// HTTP/2 lets a client that leaves end its own call and keep the connection. Over HTTP/1.1 the same cancel
// closes the connection, which costs a local port. An http:// WAF must accept HTTP/2 without TLS (prior
// knowledge) and an https:// WAF must offer it in the TLS handshake; there is no HTTP/1.1 fallback.
//
// Each call in progress has a connection of its own, kept for the next call. HTTP/2 could send every call
// over one connection, but nginx serves a connection with one worker process, so one CPU core would inspect
// everything. It would also leave the calls unbounded: MaxConnsPerHost counts connections, not calls.
func NewTransport(base *http.Transport, maxCalls int) *Transport {
	if base.TLSClientConfig == nil {
		base.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	base.Protocols = new(http.Protocols)
	base.Protocols.SetHTTP2(true)
	base.Protocols.SetUnencryptedHTTP2(true)
	return &Transport{base: base, slots: make(chan struct{}, maxCalls)}
}

// Transport bounds the calls in progress and gives each one its own HTTP/2 connection. Build it with
// NewTransport.
type Transport struct {
	base  *http.Transport
	slots chan struct{}

	mu sync.Mutex
	// free holds the transports without a call, one connection each. The last one used is taken first, so
	// the connections that the load does not need reach their idle timeout.
	free []*http.Transport
}

// take returns the transport for one call. The caller holds a slot.
func (t *Transport) take() *http.Transport {
	t.mu.Lock()
	defer t.mu.Unlock()
	last := len(t.free) - 1
	if last < 0 {
		conn := t.base.Clone()
		// Clone shares the ALPN list, and the first call of each clone appends to it.
		conn.TLSClientConfig.NextProtos = slices.Clone(conn.TLSClientConfig.NextProtos)
		return conn
	}
	conn := t.free[last]
	t.free = t.free[:last]
	return conn
}

// release gives back the transport of a finished call, then its slot.
func (t *Transport) release(conn *http.Transport) {
	t.mu.Lock()
	t.free = append(t.free, conn)
	t.mu.Unlock()
	<-t.slots
}

// RoundTrip waits for a free slot, then makes the call. The wait ends with the request's context, which
// carries the leg's HTTP timeout, so a client that leaves while it waits never reaches the WAF.
// The slot is held until the response body is closed.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	select {
	case t.slots <- struct{}{}:
	case <-req.Context().Done():
		closeRequestBody(req)
		return nil, req.Context().Err()
	}
	// Both cases can be ready: do not call the WAF for a client that already left.
	if err := req.Context().Err(); err != nil {
		<-t.slots
		closeRequestBody(req)
		return nil, err
	}
	conn := t.take()
	res, err := conn.RoundTrip(req)
	if err != nil {
		t.release(conn)
		return nil, err
	}
	res.Body = &slotBody{ReadCloser: res.Body, transport: t, conn: conn}
	return res, nil
}

// CloseIdleConnections closes the idle WAF connections.
func (t *Transport) CloseIdleConnections() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, conn := range t.free {
		conn.CloseIdleConnections()
	}
}

// closeRequestBody closes the body of a request that is not sent, as http.RoundTripper requires.
func closeRequestBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}

// slotBody frees its call's slot when the response body is closed.
type slotBody struct {
	io.ReadCloser
	once      sync.Once
	transport *Transport
	conn      *http.Transport
}

// Close closes the body and frees the slot once.
func (b *slotBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(func() { b.transport.release(b.conn) })
	return err
}
