package wafhop

import (
	"errors"
	"io"
	"net/http"
)

// ResponseBodyLimit is the largest WAF response body a leg reads: a CRS block page or an AppSec envelope.
const ResponseBodyLimit = 1 << 20 // 1 MiB

// responseDrainLimit caps how much of an unused WAF response body is drained, so keep-alive can reuse
// the connection without waiting for a body that does not end.
const responseDrainLimit = 256 << 10

// ErrResponseTooLarge is a WAF response body over ResponseBodyLimit.
var ErrResponseTooLarge = errors.New("wafhop:responseTooLarge")

// ReadResponseBody reads a WAF response body whole, so nothing of it is still on the WAF connection when
// the bouncer writes to the client. A body over ResponseBodyLimit is ErrResponseTooLarge. Any other error
// is the read failure as it came: the leg tells a client that left (IsInboundCanceled) from a WAF failure.
func ReadResponseBody(res *http.Response) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(res.Body, ResponseBodyLimit+1))
	if err != nil {
		return nil, err
	}
	if len(body) > ResponseBodyLimit {
		return nil, ErrResponseTooLarge
	}
	return body, nil
}

// ReleaseResponse gives the WAF connection back: it drains a bounded rest of the body, then closes it.
// Each leg defers it right after the WAF call, so it always runs before the bouncer writes to the client.
func ReleaseResponse(res *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, responseDrainLimit))
	_ = res.Body.Close()
}
