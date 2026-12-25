// Package answerwriter writes the responses the plugin sends itself, under a write deadline.
// Without one, a client that stops reading keeps the request, its goroutine, and the page in memory
// until the operating system gives the connection up, which may never happen.
// A request the plugin passes on does not use this package.
package answerwriter

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strconv"
	"time"
)

// heldBodyLimit is how much of a body is held before anything is sent, so a response that fits keeps the
// Content-Length that Finish's flush would otherwise replace by chunks. net/http holds 2048 bytes on
// HTTP/1.1 and 4096 on HTTP/2.
const heldBodyLimit = 4096

// What Finish returns for a response that did not reach the client whole.
const (
	CutTimeout = "timeout" // the write deadline had passed
	CutClosed  = "closed"  // the client left before it
)

// Writer is the http.ResponseWriter for one response the plugin writes itself.
// The write deadline is set when the response starts, not when the request arrives.
type Writer struct {
	client  http.ResponseWriter
	req     *http.Request
	timeout time.Duration
	arrived time.Time

	status   int
	held     []byte
	started  bool
	deadline time.Time // zero when this Writer set none
	writeErr error
}

// New wraps client for the request that just arrived. timeout bounds the response from its first byte.
func New(client http.ResponseWriter, req *http.Request, timeout time.Duration) *Writer {
	return &Writer{client: client, req: req, timeout: timeout, arrived: time.Now()}
}

// Controller is the response controller of the client connection behind rw.
// net/http cannot unwrap a Writer that Yaegi interprets, so the controller is built on the client writer.
func Controller(rw http.ResponseWriter) *http.ResponseController {
	if answer, ok := rw.(*Writer); ok {
		return http.NewResponseController(answer.client)
	}
	return http.NewResponseController(rw)
}

// Header is the header map of the client response.
func (w *Writer) Header() http.Header {
	return w.client.Header()
}

// WriteHeader records the status. It is sent with the first bytes that do not fit in the held body, or by Finish.
func (w *Writer) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

// Write holds a small body and sends a larger one. It never fails: Finish reports a client that did not
// get the response, and what is written after that is dropped.
func (w *Writer) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	if !w.started && len(w.held)+len(p) <= heldBodyLimit {
		w.held = append(w.held, p...)
		return len(p), nil
	}
	w.start()
	w.send(p)
	return len(p), nil
}

// Finish sends what is left and flushes it inside the deadline, because net/http would otherwise send it
// after the handler returned. Then it clears the deadline, which the next request on a kept-alive
// connection would inherit. After a failure the deadline stays: that connection or stream is not reused.
// It returns CutTimeout or CutClosed, or empty when the response is complete or nothing was written.
func (w *Writer) Finish() string {
	if w.status == 0 {
		return ""
	}
	if !w.started {
		w.declareHeldLength()
		w.start()
	}
	if w.deadline.IsZero() {
		return w.cut()
	}
	ctrl := http.NewResponseController(w.client)
	if w.writeErr == nil {
		if err := ctrl.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			w.writeErr = err
		}
	}
	if w.writeErr == nil {
		_ = ctrl.SetWriteDeadline(time.Time{})
	}
	return w.cut()
}

// start sends the status and the held body. The deadline is set after WriteHeader: a Traefik router
// writeTimeout sets its own on that call and would replace an earlier one.
func (w *Writer) start() {
	if w.started {
		return
	}
	w.started = true
	w.client.WriteHeader(w.status)
	w.setDeadline(time.Now())
	if len(w.held) > 0 {
		w.send(w.held)
		w.held = nil
	}
}

// send writes p to the client unless an earlier write failed.
func (w *Writer) send(p []byte) {
	if w.writeErr == nil {
		_, w.writeErr = w.client.Write(p) //nolint:gosec // G705 the callers write the pages of the plugin and of its WAFs
	}
}

// setDeadline sets the earliest of the timeout and the limit Traefik already put on this response.
// A client writer without write deadlines, as on Traefik before v3.7.17, leaves the response unbounded.
func (w *Writer) setDeadline(now time.Time) {
	deadline := now.Add(w.timeout)
	routerLimit, hasRouterLimit := w.req.Context().Deadline()
	if hasRouterLimit {
		// Once its limit has passed, Traefik has cleared its own deadline: the timeout is the only one left.
		if routerLimit.After(now) && routerLimit.Before(deadline) {
			deadline = routerLimit
		}
	} else if limit := entrypointWriteLimit(w.req.Context(), w.arrived); !limit.IsZero() {
		// An entrypoint limit that has passed already cuts the connection: leave it.
		if !limit.After(now) {
			return
		}
		if limit.Before(deadline) {
			deadline = limit
		}
	}
	if err := http.NewResponseController(w.client).SetWriteDeadline(deadline); err != nil {
		return
	}
	w.deadline = deadline
}

// entrypointWriteLimit is when the writeTimeout of the server ends for a request that arrived at arrived,
// or the zero time when the server has none.
func entrypointWriteLimit(ctx context.Context, arrived time.Time) time.Time {
	server, ok := ctx.Value(http.ServerContextKey).(*http.Server)
	if !ok || server.WriteTimeout <= 0 {
		return time.Time{}
	}
	return arrived.Add(server.WriteTimeout)
}

// declareHeldLength sets Content-Length as net/http does for a response it holds whole.
func (w *Writer) declareHeldLength() {
	if w.status < http.StatusOK || w.status == http.StatusNoContent || w.status == http.StatusNotModified {
		return
	}
	if w.req.Method == http.MethodHead && len(w.held) == 0 {
		return
	}
	if w.Header().Get("Content-Length") == "" {
		w.Header().Set("Content-Length", strconv.Itoa(len(w.held)))
	}
}

// cut says why the response did not reach the client whole. HTTP/2 reports an expired deadline as a closed
// stream, so the clock decides, not the error.
func (w *Writer) cut() string {
	if w.writeErr == nil {
		return ""
	}
	if errors.Is(w.writeErr, os.ErrDeadlineExceeded) || (!w.deadline.IsZero() && !time.Now().Before(w.deadline)) {
		return CutTimeout
	}
	return CutClosed
}
