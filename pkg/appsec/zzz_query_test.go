package appsec

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

// Test_appsecQuery_clientDisconnected is a regression for
// https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/issues/395
func Test_appsecQuery_clientDisconnected(t *testing.T) {
	clientGoneErrs := []struct {
		name string
		err  error
	}{
		{name: "context canceled", err: context.Canceled},
		{name: "deadline exceeded", err: context.DeadlineExceeded},
		{name: "unexpected EOF", err: io.ErrUnexpectedEOF},
	}
	for _, goneCase := range clientGoneErrs {
		t.Run(goneCase.name+"/ban-action-still-disconnects", func(t *testing.T) {
			assertClientDisconnectedQuery(t, goneCase.err, configuration.FailureActionBan)
		})
		t.Run(goneCase.name+"/passthrough-action-still-disconnects", func(t *testing.T) {
			assertClientDisconnectedQuery(t, goneCase.err, configuration.FailureActionPassthrough)
		})
	}
	t.Run("any read error with a canceled request context disconnects", assertCanceledContextReadErrIsDisconnect)
	t.Run("unclassified read error with a live context is ErrClientBodyRead", assertUnclassifiedBodyReadIsClientBodyRead)
}

func Test_appsecQuery_reusesConnection(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusForbidden, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var mu sync.Mutex
			conns := map[string]bool{}
			appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				mu.Lock()
				conns[r.RemoteAddr] = true
				mu.Unlock()
				rw.WriteHeader(status)
				if _, errWrite := rw.Write([]byte(`{"action":"allow"}`)); errWrite != nil {
					t.Errorf("appsec stub write: %v", errWrite)
				}
			}))
			defer appsecServer.Close()
			appsecURL, _ := url.Parse(appsecServer.URL)
			client := newQueryClient(appsecURL, appsecServer.Client())
			const calls = 10
			for i := 0; i < calls; i++ { //nolint:intrange
				req, _ := http.NewRequest(http.MethodGet, "http://localhost/", nil)
				_, _ = client.Query(withTestAddress(req), Policy{FailureAction: configuration.FailureActionPassthrough}, nil)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(conns) != 1 {
				t.Errorf("Query() opened %d connections for %d calls, want 1 (response body not drained?)", len(conns), calls)
			}
		})
	}
}

// Test_appsecQuery_userAgentIncludesPluginVersion checks AppSec Query User-Agent includes the Client plugin version.
func Test_appsecQuery_userAgentIncludesPluginVersion(t *testing.T) {
	const wantVersion = "v9.9.9-test"
	gotUA := ""
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write([]byte(`{"action":"allow"}`))
	}))
	defer appsecServer.Close()
	appsecURL, _ := url.Parse(appsecServer.URL)
	client := newQueryClient(appsecURL, appsecServer.Client())
	client.pluginVersion = wantVersion
	_, err := client.Query(buildTestRequest(), Policy{}, nil)
	if err != nil {
		t.Fatalf("Query() returned error: %v", err)
	}
	wantUA := "Crowdsec-Bouncer-Traefik-Plugin/" + wantVersion
	if gotUA != wantUA {
		t.Fatalf("User-Agent %q want %q", gotUA, wantUA)
	}
}

func Test_appsecQuery_allowJSONPasses(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write([]byte(`{"action":"allow"}`))
	}))
	defer appsecServer.Close()
	appsecURL, _ := url.Parse(appsecServer.URL)
	decision, err := newQueryClient(appsecURL, appsecServer.Client()).Query(buildTestRequest(), Policy{}, nil)
	if err != nil {
		t.Fatalf("Query() returned error: %v", err)
	}
	if decision == nil || decision.Action != ActionAllow {
		t.Fatalf("Query() want allow decision, got %#v", decision)
	}
}

func Test_appsecQuery_emptyOKPasses(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))
	defer appsecServer.Close()
	appsecURL, _ := url.Parse(appsecServer.URL)
	decision, err := newQueryClient(appsecURL, appsecServer.Client()).Query(buildTestRequest(), Policy{}, nil)
	if err != nil {
		t.Fatalf("Query() returned error: %v", err)
	}
	if decision == nil || decision.Action != ActionAllow {
		t.Fatalf("Query() want allow for empty 200, got %#v", decision)
	}
}

func Test_appsecQuery_challengeJSON(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusForbidden)
		_, _ = rw.Write([]byte(`{"action":"challenge","http_status":200,"user_body_content":"<html>challenge</html>"}`))
	}))
	defer appsecServer.Close()
	appsecURL, _ := url.Parse(appsecServer.URL)
	decision, err := newQueryClient(appsecURL, appsecServer.Client()).Query(buildTestRequest(), Policy{}, nil)
	if err != nil {
		t.Fatalf("Query() returned error: %v", err)
	}
	if decision == nil || decision.Action != ActionChallenge {
		t.Fatalf("Query() want challenge, got %#v", decision)
	}
	if decision.HTTPStatus != http.StatusOK || decision.UserBodyContent != "<html>challenge</html>" {
		t.Fatalf("Query() challenge fields: %#v", decision)
	}
}

// Test_appsecQuery_captchaJSON parses the envelope CrowdSec sends for SetRemediation("captcha"): action and status, no page.
func Test_appsecQuery_captchaJSON(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusForbidden)
		_, _ = rw.Write([]byte(`{"action":"captcha","http_status":403}`))
	}))
	defer appsecServer.Close()
	appsecURL, _ := url.Parse(appsecServer.URL)
	decision, err := newQueryClient(appsecURL, appsecServer.Client()).Query(buildTestRequest(), Policy{}, nil)
	if err != nil {
		t.Fatalf("Query() returned error: %v", err)
	}
	if decision == nil || decision.Action != ActionCaptcha {
		t.Fatalf("Query() want captcha, got %#v", decision)
	}
	if decision.HTTPStatus != http.StatusForbidden || decision.UserBodyContent != "" {
		t.Fatalf("Query() captcha fields: %#v", decision)
	}
}

func Test_appsecQuery_emptyForbiddenErrors(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusForbidden)
	}))
	defer appsecServer.Close()
	appsecURL, _ := url.Parse(appsecServer.URL)
	client := newQueryClient(appsecURL, appsecServer.Client())
	decision, err := client.Query(buildTestRequest(), Policy{}, nil)
	if err == nil {
		t.Fatal("Query() expected error for empty 403")
	}
	if decision == nil || decision.Action != "" || decision.FailureCause == "" {
		t.Fatalf("Query() returned decision: %#v", decision)
	}
	decision, err = client.Query(buildTestRequest(), Policy{FailureAction: configuration.FailureActionPassthrough}, nil)
	if err == nil {
		t.Fatal("passthrough must not allow empty 403")
	}
	if decision == nil || decision.Action != "" || decision.FailureCause == "" {
		t.Fatalf("passthrough empty 403 returned decision: %#v", decision)
	}
}

func Test_appsecQuery_oversizedOKResponsePasses(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(rw, strings.Repeat("x", int(appsecResponseBodyLimit)+1))
	}))
	defer appsecServer.Close()
	appsecURL, _ := url.Parse(appsecServer.URL)
	decision, err := newQueryClient(appsecURL, appsecServer.Client()).Query(buildTestRequest(), Policy{}, nil)
	if err != nil {
		t.Fatalf("Query() returned error: %v", err)
	}
	if decision == nil || decision.Action != ActionAllow {
		t.Fatalf("Query() want allow for oversized 200, got %#v", decision)
	}
}

// Test_appsecQuery_nonPositiveBodyLimitCapsAtDefault proves appsecBodyLimit 0 and -1 mean the 10 MiB
// cap (not "no cap"): the Client holds 10485760 and a body past it is truncated for AppSec only.
func Test_appsecQuery_nonPositiveBodyLimitCapsAtDefault(t *testing.T) {
	for _, limit := range []int64{0, -1} {
		cfg := testAppsecConfig("127.0.0.1:1")
		cfg.AppsecBodyLimit = limit
		client, err := New(cfg, logger.New("ERROR"), "test", "n", "k")
		if err != nil {
			t.Fatal(err)
		}
		client.Close()
		if client.appsecBodyLimit != configuration.DefaultAppsecBodyLimit {
			t.Fatalf("appsecBodyLimit %d: Client cap %d want %d", limit, client.appsecBodyLimit, configuration.DefaultAppsecBodyLimit)
		}
	}
	capture := &forwardCaptureRoundTripper{}
	client := newForwardCaptureClient(capture)
	payload := strings.Repeat("a", int(configuration.DefaultAppsecBodyLimit)+10)
	req := httptest.NewRequest(http.MethodPost, "http://localhost/", strings.NewReader(payload))
	if _, err := client.Query(withTestAddress(req), Policy{}, nil); err != nil {
		t.Fatalf("Query() returned error: %v", err)
	}
	if int64(len(capture.body)) != configuration.DefaultAppsecBodyLimit {
		t.Fatalf("AppSec got %d bytes want %d", len(capture.body), configuration.DefaultAppsecBodyLimit)
	}
	restored, err := io.ReadAll(req.Body)
	if err != nil || len(restored) != len(payload) {
		t.Fatalf("origin body %d bytes err=%v want %d", len(restored), err, len(payload))
	}
}

// Test_appsecQuery_rebuildsContentLengthFromForwardedBytes proves outbound length matches the copied bytes.
func Test_appsecQuery_rebuildsContentLengthFromForwardedBytes(t *testing.T) {
	const forwarded = "abcd"
	capture := &captureRoundTripper{}
	client := NewTestClient(&url.URL{Scheme: "http", Host: "appsec.example"}, &http.Client{Transport: capture}, logger.New("INFO"))
	req := httptest.NewRequest(http.MethodPost, "http://localhost/", strings.NewReader(forwarded))
	req.Header.Set("Content-Length", "999")
	req.Header.Set("Transfer-Encoding", "chunked")
	_, err := client.Query(withTestAddress(req), Policy{}, nil)
	if err != nil {
		t.Fatalf("Query() returned error: %v", err)
	}
	if capture.contentLength != int64(len(forwarded)) {
		t.Fatalf("ContentLength field %d want %d", capture.contentLength, len(forwarded))
	}
	if capture.contentLengthHeader != "4" {
		t.Fatalf("Content-Length header %q want %q", capture.contentLengthHeader, "4")
	}
	if capture.transferEncoding != "" {
		t.Fatalf("Transfer-Encoding header %q want empty", capture.transferEncoding)
	}
}

// Test_appsecQuery_forwardsBodyOnlyForBodyMethods proves a readable body reaches AppSec only on
// methods that legitimately carry one; a GET with a body must not be forwarded as a POST.
func Test_appsecQuery_forwardsBodyOnlyForBodyMethods(t *testing.T) {
	const payload = "hello-appsec-body"
	tests := []struct {
		name        string
		method      string
		wantForward bool
	}{
		{name: "get body is not forwarded", method: http.MethodGet, wantForward: false},
		{name: "head body is not forwarded", method: http.MethodHead, wantForward: false},
		{name: "options body is not forwarded", method: http.MethodOptions, wantForward: false},
		{name: "post body is forwarded", method: http.MethodPost, wantForward: true},
		{name: "put body is forwarded", method: http.MethodPut, wantForward: true},
		{name: "patch body is forwarded", method: http.MethodPatch, wantForward: true},
		{name: "delete body is forwarded", method: http.MethodDelete, wantForward: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantMethod, wantBody, wantLength := http.MethodGet, "", ""
			if tt.wantForward {
				wantMethod, wantBody, wantLength = http.MethodPost, payload, strconv.Itoa(len(payload))
			}
			capture := &forwardCaptureRoundTripper{}
			req := httptest.NewRequest(tt.method, "http://localhost/", strings.NewReader(payload))
			if _, err := newForwardCaptureClient(capture).Query(withTestAddress(req), Policy{}, nil); err != nil {
				t.Fatalf("Query() returned error: %v", err)
			}
			if capture.method != wantMethod {
				t.Errorf("AppSec method %q want %q", capture.method, wantMethod)
			}
			if capture.body != wantBody {
				t.Errorf("AppSec body %q want %q", capture.body, wantBody)
			}
			if got := capture.header.Get("Content-Length"); got != wantLength {
				t.Errorf("Content-Length header %q want %q", got, wantLength)
			}
			if got := capture.header.Get(crowdsecAppsecVerbHeader); got != tt.method {
				t.Errorf("%s %q want %q", crowdsecAppsecVerbHeader, got, tt.method)
			}
			origin, err := io.ReadAll(req.Body)
			if err != nil {
				t.Fatalf("origin body: %v", err)
			}
			if string(origin) != payload {
				t.Errorf("origin body %q want %q", origin, payload)
			}
		})
	}
}

// Test_appsecQuery_stripsHopByHopHeaders proves connection-scoped headers never reach the listener.
func Test_appsecQuery_stripsHopByHopHeaders(t *testing.T) {
	hopByHop := []string{
		"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Te", "Trailer", "Transfer-Encoding", "Upgrade",
	}
	capture := &forwardCaptureRoundTripper{}
	req := httptest.NewRequest(http.MethodPost, "http://localhost/", strings.NewReader("payload"))
	for _, name := range hopByHop {
		req.Header.Set(name, "probe")
	}
	req.Header.Set("Cookie", "session=keep")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	if _, err := newForwardCaptureClient(capture).Query(withTestAddress(req), Policy{}, nil); err != nil {
		t.Fatalf("Query() returned error: %v", err)
	}
	for _, name := range hopByHop {
		if got := capture.header.Get(name); got != "" {
			t.Errorf("hop-by-hop header %s reached AppSec with %q", name, got)
		}
	}
	if got := capture.header.Get("Cookie"); got != "session=keep" {
		t.Errorf("Cookie %q want %q", got, "session=keep")
	}
	if got := capture.header.Get("X-Forwarded-For"); got != "1.2.3.4" {
		t.Errorf("X-Forwarded-For %q want %q", got, "1.2.3.4")
	}
}

// Test_appsecQuery_forwardsHTTPVersion proves Query encodes inbound ProtoMajor/ProtoMinor
// as two ASCII digits on X-Crowdsec-Appsec-Http-Version, and omits the header when ProtoMajor is 0.
func Test_appsecQuery_forwardsHTTPVersion(t *testing.T) {
	tests := []struct {
		name       string
		protoMajor int
		protoMinor int
		want       string
	}{
		{name: "http1.1 encodes as 11", protoMajor: 1, protoMinor: 1, want: "11"},
		{name: "http2 encodes as 20", protoMajor: 2, protoMinor: 0, want: "20"},
		{name: "http3 encodes as 30", protoMajor: 3, protoMinor: 0, want: "30"},
		{name: "protoMajor 0 omits header", protoMajor: 0, protoMinor: 0, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			capture := &forwardCaptureRoundTripper{}
			req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
			req.ProtoMajor = tt.protoMajor
			req.ProtoMinor = tt.protoMinor
			if _, err := newForwardCaptureClient(capture).Query(withTestAddress(req), Policy{}, nil); err != nil {
				t.Fatalf("Query() returned error: %v", err)
			}
			got := capture.header.Get(crowdsecAppsecHTTPVersionHeader)
			if got != tt.want {
				t.Errorf("%s %q want %q", crowdsecAppsecHTTPVersionHeader, got, tt.want)
			}
		})
	}
}

// Test_isMethodWithForwardableBody proves the methods whose body is copied to AppSec.
func Test_isMethodWithForwardableBody(t *testing.T) {
	tests := []struct {
		method      string
		wantForward bool
	}{
		{method: http.MethodPost, wantForward: true},
		{method: http.MethodPut, wantForward: true},
		{method: http.MethodPatch, wantForward: true},
		{method: http.MethodDelete, wantForward: true},
		{method: http.MethodGet, wantForward: false},
		{method: http.MethodHead, wantForward: false},
		{method: http.MethodOptions, wantForward: false},
	}
	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			if got := isMethodWithForwardableBody(tt.method); got != tt.wantForward {
				t.Errorf("isMethodWithForwardableBody(%q) = %v, want %v", tt.method, got, tt.wantForward)
			}
		})
	}
}

// Test_appsecQuery_uriIsOriginForm proves X-Crowdsec-Appsec-Uri carries path and query only
// (no scheme, no host) for every inbound target form, and the host header stays Request.Host.
func Test_appsecQuery_uriIsOriginForm(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		host     string
		proto    string
		protoMaj int
		wantURI  string
	}{
		{name: "origin-form under https", target: "/foo?q=1", host: "app.example", proto: "https", protoMaj: 1, wantURI: "/foo?q=1"},
		{name: "absolute-form", target: "http://app.example/foo?q=1", host: "app.example", protoMaj: 1, wantURI: "/foo?q=1"},
		{name: "HTTP/2 path", target: "/foo?q=1", host: "app.example", proto: "https", protoMaj: 2, wantURI: "/foo?q=1"},
		{name: "query string kept raw", target: "/search?a=1&b=%20x", host: "app.example", protoMaj: 1, wantURI: "/search?a=1&b=%20x"},
		{name: "encoded path", target: "/a%2Fb", host: "app.example", protoMaj: 1, wantURI: "/a%2Fb"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotURI := ""
			gotHost := ""
			appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				gotURI = r.Header.Get(crowdsecAppsecURIHeader)
				gotHost = r.Header.Get(crowdsecAppsecHostHeader)
				rw.WriteHeader(http.StatusOK)
				_, _ = rw.Write([]byte(`{"action":"allow"}`))
			}))
			defer appsecServer.Close()
			appsecURL, _ := url.Parse(appsecServer.URL)
			httpReq := httptest.NewRequest(http.MethodGet, tt.target, nil)
			httpReq.Host = tt.host
			httpReq.ProtoMajor = tt.protoMaj
			if tt.proto != "" {
				httpReq.Header.Set("X-Forwarded-Proto", tt.proto)
			}
			_, err := newQueryClient(appsecURL, appsecServer.Client()).Query(clientrequest.New(httpReq, "1.2.3.4", net.ParseIP("1.2.3.4")), Policy{}, nil)
			if err != nil {
				t.Fatalf("Query() returned error: %v", err)
			}
			if gotURI != tt.wantURI {
				t.Fatalf("X-Crowdsec-Appsec-Uri %q want %q", gotURI, tt.wantURI)
			}
			if strings.Contains(gotURI, "://") || strings.Contains(gotURI, tt.host) {
				t.Fatalf("X-Crowdsec-Appsec-Uri %q carries a scheme or host", gotURI)
			}
			if gotHost != tt.host {
				t.Fatalf("X-Crowdsec-Appsec-Host %q", gotHost)
			}
		})
	}
}

func Test_appsecQuery_oversizedForbiddenResponseBlocks(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(rw, strings.Repeat("x", int(appsecResponseBodyLimit)+1))
	}))
	defer appsecServer.Close()
	appsecURL, _ := url.Parse(appsecServer.URL)
	decision, err := newQueryClient(appsecURL, appsecServer.Client()).Query(buildTestRequest(), Policy{}, nil)
	if err == nil {
		t.Fatal("Query() expected error, got nil")
	}
	if decision == nil || decision.Action != "" || decision.FailureCause == "" {
		t.Fatalf("Query() returned decision: %#v", decision)
	}
}

// appsecNamespaceValuesForTest returns every header in the AppSec namespace on header, keyed as stored.
func appsecNamespaceValuesForTest(header http.Header) map[string][]string {
	namespaced := map[string][]string{}
	for name, values := range header {
		if configuration.IsAppsecHeaderName(name) {
			namespaced[name] = values
		}
	}
	return namespaced
}

// Test_appsecQuery_dropsClientAppsecHeaders proves Query forwards no client header in the AppSec namespace,
// whatever its casing, and that the plugin's own AppSec headers carry one value each.
func Test_appsecQuery_dropsClientAppsecHeaders(t *testing.T) {
	capture := &forwardCaptureRoundTripper{}
	req := httptest.NewRequest(http.MethodGet, "http://localhost/path", nil)
	req.ProtoMajor = 0
	req.ProtoMinor = 9
	req.Header.Set(crowdsecAppsecTransactionHeader, "client-chosen")
	req.Header["x-crowdsec-appsec-transaction-id"] = []string{"noncanonical"}
	req.Header.Set(crowdsecAppsecHTTPVersionHeader, "09")
	req.Header.Set("X-Crowdsec-Appsec-Foo", "bar")
	req.Header.Set(crowdsecAppsecIPHeader, "9.9.9.9")
	req.Header.Set(crowdsecAppsecHostHeader, "spoofed.example")
	req.Header.Set(crowdsecAppsecHeader, "client-key")
	req.Header.Set("X-Custom", "1")
	if _, err := newForwardCaptureClient(capture).Query(withTestAddress(req), Policy{}, nil); err != nil {
		t.Fatalf("Query() returned error: %v", err)
	}
	// Only the headers the plugin sets remain in the namespace, one plugin value each (the test client has an empty key).
	want := map[string]string{
		crowdsecAppsecHeader:     "",
		crowdsecAppsecIPHeader:   "1.2.3.4",
		crowdsecAppsecVerbHeader: http.MethodGet,
		crowdsecAppsecHostHeader: "localhost",
		crowdsecAppsecURIHeader:  "/path",
		crowdsecAppsecUserAgent:  "",
	}
	namespaced := appsecNamespaceValuesForTest(capture.header)
	if len(namespaced) != len(want) {
		t.Errorf("AppSec namespace on the AppSec request = %q, want only %v", namespaced, want)
	}
	for name, values := range namespaced {
		wantValue, kept := want[name]
		if !kept {
			t.Errorf("client header %s reached AppSec with %q", name, values)
			continue
		}
		if len(values) != 1 || values[0] != wantValue {
			t.Errorf("%s = %q, want exactly [%q]", name, values, wantValue)
		}
	}
	if got := capture.header.Get("X-Custom"); got != "1" {
		t.Errorf("X-Custom %q want %q", got, "1")
	}
}

// Test_appsecQuery_sendsPolicyTransactionID proves Query sets X-Crowdsec-Appsec-Transaction-Id from the
// policy, once and over a client value, and sends none when the policy id is empty.
func Test_appsecQuery_sendsPolicyTransactionID(t *testing.T) {
	tests := []struct {
		name          string
		clientValue   string
		transactionID string
		want          []string
	}{
		{name: "policy id sent", transactionID: "req-42", want: []string{"req-42"}},
		{name: "policy id wins over a client value", clientValue: "client-chosen", transactionID: "req-42", want: []string{"req-42"}},
		{name: "empty policy id sends nothing", want: nil},
		{name: "empty policy id drops a client value", clientValue: "client-chosen", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			capture := &forwardCaptureRoundTripper{}
			req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
			if tt.clientValue != "" {
				req.Header.Set(crowdsecAppsecTransactionHeader, tt.clientValue)
			}
			if _, err := newForwardCaptureClient(capture).Query(withTestAddress(req), Policy{TransactionID: tt.transactionID}, nil); err != nil {
				t.Fatalf("Query() returned error: %v", err)
			}
			got := capture.header.Values(crowdsecAppsecTransactionHeader)
			if len(got) != len(tt.want) || (len(got) == 1 && got[0] != tt.want[0]) {
				t.Errorf("%s = %q, want %q", crowdsecAppsecTransactionHeader, got, tt.want)
			}
		})
	}
}

// Test_DropClientAppsecHeaders proves the helper removes every key in the namespace, in any casing,
// and keeps every other key.
func Test_DropClientAppsecHeaders(t *testing.T) {
	tests := []struct {
		name     string
		header   http.Header
		wantKeys []string
	}{
		{name: "canonical key", header: http.Header{"X-Crowdsec-Appsec-Transaction-Id": {"a"}}, wantKeys: nil},
		{name: "lower-case key", header: http.Header{"x-crowdsec-appsec-transaction-id": {"a"}}, wantKeys: nil},
		{name: "upper-case key", header: http.Header{"X-CROWDSEC-APPSEC-FOO": {"a"}}, wantKeys: nil},
		{name: "prefix alone is in the namespace", header: http.Header{"X-Crowdsec-Appsec-": {"a"}}, wantKeys: nil},
		{name: "similar names stay", header: http.Header{"X-Crowdsec-Appsec": {"a"}, "X-Crowdsec-Appsecfoo": {"b"}, "X-Request-Id": {"c"}}, wantKeys: []string{"X-Crowdsec-Appsec", "X-Crowdsec-Appsecfoo", "X-Request-Id"}},
		{name: "mixed", header: http.Header{"X-Crowdsec-Appsec-Ip": {"a"}, "X-Custom": {"1"}}, wantKeys: []string{"X-Custom"}},
		{name: "empty", header: http.Header{}, wantKeys: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			DropClientAppsecHeaders(tt.header)
			if len(tt.header) != len(tt.wantKeys) {
				t.Fatalf("keys after drop = %v, want %v", tt.header, tt.wantKeys)
			}
			for _, key := range tt.wantKeys {
				if _, kept := tt.header[key]; !kept {
					t.Errorf("key %s removed, want kept", key)
				}
			}
		})
	}
}
