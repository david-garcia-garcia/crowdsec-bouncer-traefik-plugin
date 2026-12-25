package modsecurity

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/wafhop"
)

const (
	// MsgUnavailable is the debounced ERROR line when the sidecar gives no verdict.
	MsgUnavailable = "crowdsec modsec sidecar unavailable"
	// MsgBlockPageUnusable is the debounced WARN line when the sidecar blocks but its page cannot be relayed.
	MsgBlockPageUnusable = "crowdsec modsec block page unusable"
)

var (
	// ErrUnavailable means the sidecar gave no verdict: unreachable, timeout, HTTP 5xx, or a request that
	// could not be built. The bouncer applies bouncerModsecFailureAction.
	ErrUnavailable = errors.New("modsecInspect:unavailable")
	// ErrGateSkip means the admission gate is backing off and the sidecar was not called.
	// As for AppSec, the bouncer answers it with bouncerModsecBackOffAction, not the failure action.
	ErrGateSkip = errors.New("modsecInspect:unhealthySkip")
	// ErrBodyTooLarge means the body is over modsecBodyLimit. The bouncer answers 413.
	ErrBodyTooLarge = wafhop.ErrBodyTooLarge
	// ErrBlockPageUnusable means the sidecar blocked the request, but its page is over
	// wafhop.ResponseBodyLimit or did not arrive whole. The status is the verdict, so the bouncer answers
	// with its own ban page and never with bouncerModsecFailureAction, whose default lets the request through.
	ErrBlockPageUnusable = errors.New("modsecInspect:blockPageUnusable")
)

// Block is a sidecar block read whole. The sidecar connection is already released, so the time the
// client takes to read the page does not hold it.
type Block struct {
	StatusCode int
	Header     http.Header
	Page       []byte
}

// Inspect copies req to the CRS sidecar and classifies its status. It never writes the client response.
//
//   - nil, nil: allow (sidecar 2xx). The caller continues to next.
//   - block, nil: block (sidecar 3xx or 4xx). The caller sends it with WriteBlock.
//   - nil, err: ErrUnavailable, ErrBlockPageUnusable, ErrGateSkip, ErrBodyTooLarge,
//     wafhop.ErrBodyReadTimeout, wafhop.ErrClientDisconnected, or wafhop.ErrClientBodyRead.
//
// Any body is read before admission, with or without Content-Length. ctrl is the inbound request's
// response controller: a body without Content-Length is read under modsecBodyReadTimeout, and
// ctrl cuts that read when the deadline fires (nil falls back to closing the body, which cuts HTTP/2 only).
func (c *Client) Inspect(req *http.Request, ctrl *http.ResponseController) (*Block, error) {
	var body []byte
	if wafhop.HasBody(req) {
		read, err := wafhop.ReadBody(req, c.bodyLimit, wafhop.RejectOverLimit, ctrl, c.bodyReadTimeout)
		if err != nil {
			return nil, err
		}
		body = read
	}

	ticket, admitErr := c.gate.Admit(req.Context())
	if admitErr != nil {
		if wafhop.IsInboundCanceled(req, admitErr) {
			return nil, wafhop.ErrClientDisconnected
		}
		c.log.Error("fail to admit ModSec request", "error", admitErr)
		return nil, fmt.Errorf("%w: admission: %s", ErrUnavailable, admitErr.Error())
	}
	if !ticket.Admitted {
		return nil, ErrGateSkip
	}

	proxyReq, err := http.NewRequestWithContext(req.Context(), req.Method, c.modsecURL+req.URL.RequestURI(), bytes.NewReader(body)) //nolint:gosec // G704 the sidecar URL comes from the operator configuration
	if err != nil {
		return nil, fmt.Errorf("%w: build request: %s", ErrUnavailable, err.Error())
	}
	// The sidecar sees the end-to-end request. Hop-by-hop headers belong to the client connection,
	// and Content-Length is rebuilt from the bytes forwarded.
	wafhop.CopyEndToEndHeaders(proxyReq.Header, req.Header, "Content-Length")
	proxyReq.Host = req.Host

	resp, err := c.httpClient.Do(proxyReq) //nolint:gosec // G704 same request
	if err != nil {
		if wafhop.IsInboundCanceled(req, err) {
			return nil, wafhop.ErrClientDisconnected
		}
		c.gate.Record(ticket, false)
		logger.Debounced(c.log, slog.LevelError, 5*time.Second, MsgUnavailable, "host", sidecarLogHost(c.modsecURL), "reason", "unreachable", "error", transportCause(err))
		return nil, fmt.Errorf("%w: %s", ErrUnavailable, err.Error())
	}

	// Release every sidecar response here, before the bouncer writes to the client.
	defer wafhop.ReleaseResponse(resp)

	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 500:
		block, err := c.readBlock(req, resp)
		if errors.Is(err, wafhop.ErrClientDisconnected) {
			return nil, err
		}
		// The sidecar gave its verdict, also when its page is unusable.
		c.gate.Record(ticket, true)
		return block, err
	case resp.StatusCode >= 500:
		c.gate.Record(ticket, false)
		logger.Debounced(c.log, slog.LevelError, 5*time.Second, MsgUnavailable, "host", sidecarLogHost(c.modsecURL), "reason", "status", "statusCode", resp.StatusCode)
		return nil, fmt.Errorf("%w: sidecar status %d", ErrUnavailable, resp.StatusCode)
	default:
		c.gate.Record(ticket, true)
		return nil, nil //nolint:nilnil // a nil block with a nil error is the allow verdict
	}
}

// readBlock reads the sidecar's block page whole.
// A client that leaves meanwhile is wafhop.ErrClientDisconnected; any other failure is ErrBlockPageUnusable.
func (c *Client) readBlock(req *http.Request, resp *http.Response) (*Block, error) {
	page, err := wafhop.ReadResponseBody(resp)
	if err != nil {
		if wafhop.IsInboundCanceled(req, err) {
			return nil, wafhop.ErrClientDisconnected
		}
		logger.Debounced(c.log, slog.LevelWarn, 5*time.Second, MsgBlockPageUnusable, "host", sidecarLogHost(c.modsecURL), "statusCode", resp.StatusCode, "error", err)
		return nil, fmt.Errorf("%w: %s", ErrBlockPageUnusable, err.Error())
	}
	// A page the sidecar sent chunked has no Content-Length. HEAD and 304 carry no page: the sidecar's value stays.
	if req.Method != http.MethodHead && resp.StatusCode != http.StatusNotModified {
		resp.Header.Set("Content-Length", strconv.Itoa(len(page)))
	}
	return &Block{StatusCode: resp.StatusCode, Header: resp.Header, Page: page}, nil
}

// WriteBlock sends a sidecar block to the visitor: end-to-end headers except Server, the status, then
// the page ModSecurity produced. A header already on rw keeps its value unless the sidecar sends the
// same name. Cache-Control defaults to no-cache, no-store, so a cache in front of Traefik does not store
// the block; a Cache-Control the sidecar sends replaces it. The error is the failed write to the visitor.
func WriteBlock(rw http.ResponseWriter, block *Block) error {
	dst := rw.Header()
	dst.Set("Cache-Control", "no-cache, no-store")
	for name := range block.Header {
		dst.Del(name)
	}
	wafhop.CopyEndToEndHeaders(dst, block.Header, "Server")
	rw.WriteHeader(block.StatusCode)
	if len(block.Page) == 0 {
		return nil
	}
	_, err := rw.Write(block.Page) //nolint:gosec // G705 the page is the block page ModSecurity asks to serve
	return err
}

// transportCause is the transport error without the request URL. The URL carries the visitor's path
// and query, which stay off logs like in sidecarLogHost.
func transportCause(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err
	}
	return err
}

// sidecarLogHost is the sidecar host for error logs. Query and userinfo stay off it.
func sidecarLogHost(modsecURL string) string {
	parsed, err := url.Parse(modsecURL)
	if err != nil || parsed.Host == "" {
		return "unknown"
	}
	return parsed.Host
}
