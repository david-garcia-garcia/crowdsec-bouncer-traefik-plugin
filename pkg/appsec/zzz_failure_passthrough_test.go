package appsec

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
)

// TestQuery_failurePassthroughMarksOnlyAFailure proves FailurePassthrough tells an allow the failure action
// made from an allow the listener gave, and that a listener body cannot set it.
func TestQuery_failurePassthroughMarksOnlyAFailure(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		status int
		body   string
		closed bool
		want   bool
	}{
		{name: "unreachable", status: http.StatusOK, closed: true, want: true},
		{name: "401", status: http.StatusUnauthorized, want: true},
		{name: "500", status: http.StatusInternalServerError, want: true},
		{name: "unexpected status", status: http.StatusTeapot, want: true},
		{name: "200", status: http.StatusOK, body: `{"action":"allow"}`},
		{name: "oversized 200", status: http.StatusOK, body: strings.Repeat("x", appsecResponseBodyLimit+1)},
		{name: "200 with no action", status: http.StatusOK, body: `{}`},
		{name: "200 that names the field", status: http.StatusOK, body: `{"action":"allow","FailurePassthrough":true,"failure_passthrough":true,"-":true}`},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			listener := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				rw.WriteHeader(testCase.status)
				_, _ = rw.Write([]byte(testCase.body))
			}))
			defer listener.Close()
			listenerURL, err := url.Parse(listener.URL)
			if err != nil {
				t.Fatal(err)
			}
			client := newQueryClient(listenerURL, listener.Client())
			if testCase.closed {
				listener.Close()
			}
			decision, err := client.Query(withTestAddress(httptest.NewRequest(http.MethodGet, "http://localhost/", nil)), Policy{FailureAction: configuration.FailureActionPassthrough}, nil)
			if err != nil || decision == nil || decision.Action != ActionAllow {
				t.Fatalf("decision=%#v err=%v want an allow", decision, err)
			}
			if decision.FailurePassthrough != testCase.want {
				t.Fatalf("FailurePassthrough=%v want %v", decision.FailurePassthrough, testCase.want)
			}
		})
	}
}
