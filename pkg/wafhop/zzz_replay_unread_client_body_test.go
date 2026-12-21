package wafhop

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newReplayTestRequest is a POST whose body is the ten bytes 0123456789.
func newReplayTestRequest() *http.Request {
	return httptest.NewRequest(http.MethodPost, "http://example.com/", strings.NewReader("0123456789"))
}

// Only a replay that still ends in the unread client body needs the bouncer to keep the server from
// discarding that rest once the response starts.
func TestReplayHasUnreadClientBody(t *testing.T) {
	t.Run("nil body", func(t *testing.T) {
		req := newReplayTestRequest()
		req.Body = nil
		if ReplayHasUnreadClientBody(req) {
			t.Fatal("true for a nil body")
		}
	})
	t.Run("no body", func(t *testing.T) {
		req := newReplayTestRequest()
		req.Body = http.NoBody
		if ReplayHasUnreadClientBody(req) {
			t.Fatal("true for http.NoBody")
		}
	})
	t.Run("body no leg buffered", func(t *testing.T) {
		if ReplayHasUnreadClientBody(newReplayTestRequest()) {
			t.Fatal("true for a body no leg buffered")
		}
	})
	t.Run("body buffered whole", func(t *testing.T) {
		req := newReplayTestRequest()
		if _, err := ReadBody(req, 10, TruncateAtLimit, nil, testBodyReadTimeout); err != nil {
			t.Fatal(err)
		}
		if ReplayHasUnreadClientBody(req) {
			t.Fatal("true for a body buffered whole at the limit")
		}
	})
	t.Run("truncated replay", func(t *testing.T) {
		req := newReplayTestRequest()
		if _, err := ReadBody(req, 4, TruncateAtLimit, nil, testBodyReadTimeout); err != nil {
			t.Fatal(err)
		}
		if !ReplayHasUnreadClientBody(req) {
			t.Fatal("false for a replay truncated at the limit")
		}
	})
	t.Run("truncated replay then the rest read under a larger limit", func(t *testing.T) {
		req := newReplayTestRequest()
		if _, err := ReadBody(req, 4, TruncateAtLimit, nil, testBodyReadTimeout); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadBody(req, 100, RejectOverLimit, nil, testBodyReadTimeout); err != nil {
			t.Fatal(err)
		}
		if ReplayHasUnreadClientBody(req) {
			t.Fatal("true after a later read buffered the rest")
		}
		if rest := readAllBody(t, req); rest != "0123456789" {
			t.Fatalf("next reads %q want the whole body", rest)
		}
	})
}
