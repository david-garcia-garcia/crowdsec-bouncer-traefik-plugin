package clientrequest

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestNew_schemeMatrix(t *testing.T) {
	tlsState := &tls.ConnectionState{}
	cases := []struct {
		name   string
		proto  *string // nil means header absent
		tlsOn  bool
		urlSch string
		want   string
	}{
		{name: "forwarded https", proto: optionalProto("https"), want: schemeHTTPS},
		{name: "forwarded HTTPS", proto: optionalProto("HTTPS"), want: schemeHTTPS},
		{name: "forwarded https trimmed", proto: optionalProto(" https "), want: schemeHTTPS},
		{name: "forwarded http", proto: optionalProto("http"), want: schemeHTTP},
		{name: "forwarded HTTP", proto: optionalProto("HTTP"), want: schemeHTTP},
		{name: "forwarded http trimmed", proto: optionalProto(" http "), want: schemeHTTP},
		{name: "proto http plus TLS", proto: optionalProto("http"), tlsOn: true, want: schemeHTTP},
		{name: "TLS fallback wss", proto: optionalProto("wss"), tlsOn: true, want: schemeHTTPS},
		{name: "TLS fallback empty", proto: optionalProto(""), tlsOn: true, want: schemeHTTPS},
		{name: "TLS fallback absent", tlsOn: true, want: schemeHTTPS},
		{name: "TLS fallback comma list", proto: optionalProto("https,http"), tlsOn: true, want: schemeHTTPS},
		{name: "HTTP fallback wss", proto: optionalProto("wss"), want: schemeHTTP},
		{name: "HTTP fallback empty", proto: optionalProto(""), want: schemeHTTP},
		{name: "HTTP fallback absent", want: schemeHTTP},
		{name: "HTTP fallback comma list", proto: optionalProto("https,http"), want: schemeHTTP},
		{name: "URL.Scheme ignored", urlSch: schemeHTTPS, want: schemeHTTP},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			httpReq := httptest.NewRequest(http.MethodGet, "/", nil)
			if testCase.proto != nil {
				httpReq.Header.Set("X-Forwarded-Proto", *testCase.proto)
			}
			if testCase.tlsOn {
				httpReq.TLS = tlsState
			}
			if testCase.urlSch != "" {
				httpReq.URL.Scheme = testCase.urlSch
			}
			got := New(httpReq, "192.0.2.1", nil)
			if got.Scheme() != testCase.want {
				t.Fatalf("scheme=%q want %q", got.Scheme(), testCase.want)
			}
		})
	}
}

func TestNew_doesNotWriteURLScheme(t *testing.T) {
	httpReq := httptest.NewRequest(http.MethodGet, "/", nil)
	httpReq.URL.Scheme = ""
	httpReq.Header.Set("X-Forwarded-Proto", "https")
	_ = New(httpReq, "192.0.2.1", nil)
	if httpReq.URL.Scheme != "" {
		t.Fatalf("URL.Scheme=%q want empty", httpReq.URL.Scheme)
	}
}

func TestNew_addressIsSnapshot(t *testing.T) {
	httpReq := httptest.NewRequest(http.MethodGet, "/", nil)
	raw := net.ParseIP("2001:0db8:0000:0000:0000:0000:0000:0001")
	got := New(httpReq, "2001:0db8:0000:0000:0000:0000:0000:0001", raw)
	raw[0] = 0
	if got.IPAddrString() != "2001:db8::1" {
		t.Fatalf("remoteIP=%q", got.IPAddrString())
	}
	if got.IPType() != "ipv6" {
		t.Fatalf("ipType=%q", got.IPType())
	}
	if !got.IPAddr().Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("ipAddr=%v", got.IPAddr())
	}
	got.IPAddr()[0] = 9
	if !got.IPAddr().Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("IPAddr getter returned the stored slice")
	}

	unparsed := New(httpReq, "not-an-ip", nil)
	if unparsed.IPAddrString() != "not-an-ip" || unparsed.IPAddr() != nil || unparsed.IPType() != "" {
		t.Fatalf("remoteIP=%q ipAddr=%v ipType=%q", unparsed.IPAddrString(), unparsed.IPAddr(), unparsed.IPType())
	}
}

// TestOriginFormURI_originFormTarget keeps path and query and ignores the scheme token and Host.
func TestOriginFormURI_originFormTarget(t *testing.T) {
	httpReq := httptest.NewRequest(http.MethodGet, "/foo?q=1", nil)
	httpReq.Host = "app.example"
	httpReq.URL.Scheme = ""
	httpReq.URL.Host = ""
	httpReq.Header.Set("X-Forwarded-Proto", "https")
	if got := New(httpReq, "192.0.2.1", nil).OriginFormURI(); got != "/foo?q=1" {
		t.Fatalf("OriginFormURI=%q", got)
	}
}

// TestOriginFormURI_absoluteFormDropsSchemeAndHosts drops URL.Scheme, URL.Host, and Request.Host.
func TestOriginFormURI_absoluteFormDropsSchemeAndHosts(t *testing.T) {
	httpReq := httptest.NewRequest(http.MethodGet, "http://url.example/foo?q=1", nil)
	httpReq.Host = "req.example"
	if httpReq.URL.Scheme != "http" || httpReq.URL.Host != "url.example" {
		t.Fatalf("precondition: URL=%#v", httpReq.URL)
	}
	if got := New(httpReq, "192.0.2.1", nil).OriginFormURI(); got != "/foo?q=1" {
		t.Fatalf("OriginFormURI=%q", got)
	}
}

// TestOriginFormURI_targets covers empty path, query, encoded path, a double-slash path, and a nil URL.
func TestOriginFormURI_targets(t *testing.T) {
	tests := []struct {
		name       string
		requestURL *url.URL
		want       string
	}{
		{name: "empty path is a slash", requestURL: &url.URL{RawQuery: "q=1"}, want: "/?q=1"},
		{name: "empty path and query", requestURL: &url.URL{}, want: "/"},
		{name: "query kept raw", requestURL: &url.URL{Path: "/s", RawQuery: "a=1&b=%20x"}, want: "/s?a=1&b=%20x"},
		{name: "encoded path keeps its spelling", requestURL: &url.URL{Path: "/a/b", RawPath: "/a%2Fb"}, want: "/a%2Fb"},
		{name: "double slash stays a path", requestURL: &url.URL{Path: "//x/y"}, want: "//x/y"},
		{name: "nil URL is a slash", requestURL: nil, want: "/"},
		{name: "path without a slash gets one", requestURL: &url.URL{Path: "x/y"}, want: "/x/y"},
		{name: "asterisk gets a slash", requestURL: &url.URL{Path: "*"}, want: "/*"},
		{name: "opaque part is left out", requestURL: &url.URL{Scheme: "x", Opaque: "y", RawQuery: "q=1"}, want: "/?q=1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			httpReq := httptest.NewRequest(http.MethodGet, "/", nil)
			httpReq.URL = tt.requestURL
			if got := New(httpReq, "192.0.2.1", nil).OriginFormURI(); got != tt.want {
				t.Fatalf("OriginFormURI=%q want %q", got, tt.want)
			}
		})
	}
}

// TestHasOpaqueTarget reads each request line as net/http does: only "scheme:rest" is opaque, and the four
// valid target forms are not, with or without a path.
func TestHasOpaqueTarget(t *testing.T) {
	tests := []struct {
		line string
		want bool
	}{
		{line: "GET /a?q=1", want: false},
		{line: "GET //a", want: false},
		{line: "GET /a:b@c", want: false},
		{line: "GET http://h.example/a", want: false},
		{line: "GET http://h.example", want: false},
		{line: "GET http://h.example?q=1", want: false},
		{line: "OPTIONS /a", want: false},
		{line: "OPTIONS *", want: false},
		{line: "OPTIONS http://h.example", want: false},
		{line: "CONNECT h.example:443", want: false},
		{line: "GET x:y", want: true},
		{line: "GET h.example:80", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			raw := tt.line + " HTTP/1.1\r\nHost: h.example\r\n\r\n"
			httpReq, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
			if err != nil {
				t.Fatal(err)
			}
			if got := New(httpReq, "192.0.2.1", nil).HasOpaqueTarget(); got != tt.want {
				t.Fatalf("HasOpaqueTarget=%v want %v", got, tt.want)
			}
		})
	}
}

// TestOriginFormURI_parsedEncodedPath keeps %2F as sent on the request line.
func TestOriginFormURI_parsedEncodedPath(t *testing.T) {
	httpReq := httptest.NewRequest(http.MethodGet, "/a%2Fb?q=1", nil)
	if got := New(httpReq, "192.0.2.1", nil).OriginFormURI(); got != "/a%2Fb?q=1" {
		t.Fatalf("OriginFormURI=%q", got)
	}
}

// TestOriginFormURI_frozenAtNew ignores URL edits made after New.
func TestOriginFormURI_frozenAtNew(t *testing.T) {
	httpReq := httptest.NewRequest(http.MethodGet, "/foo?q=1", nil)
	req := New(httpReq, "192.0.2.1", nil)
	httpReq.URL.Path = "/changed"
	httpReq.URL.RawQuery = "q=2"
	if got := req.OriginFormURI(); got != "/foo?q=1" {
		t.Fatalf("OriginFormURI=%q", got)
	}
}

func TestEstimatedSize_namedFields(t *testing.T) {
	httpReq := originFormRequest()
	httpReq.Header.Set("X-A", "b")
	httpReq.ContentLength = 10
	got := New(httpReq, "192.0.2.1", nil).EstimatedSize()
	want := int64(len("/a") + len("h") + len("X-A") + len("b") + 10)
	if got != want {
		t.Fatalf("EstimatedSize=%d want %d", got, want)
	}
}

func TestEstimatedSize_headerNameOncePerKey(t *testing.T) {
	httpReq := originFormRequest()
	httpReq.Header.Add("X-A", "b")
	httpReq.Header.Add("X-A", "c")
	httpReq.ContentLength = 0
	got := New(httpReq, "192.0.2.1", nil).EstimatedSize()
	want := int64(len("/a") + len("h") + len("X-A") + len("b") + len("c"))
	if got != want {
		t.Fatalf("EstimatedSize=%d want %d", got, want)
	}
}

func TestEstimatedSize_contentLengthCap(t *testing.T) {
	httpReq := originFormRequest()
	httpReq.ContentLength = maxContentLengthContribution + 1
	got := New(httpReq, "192.0.2.1", nil).EstimatedSize()
	want := int64(len("/a")+len("h")) + maxContentLengthContribution
	if got != want {
		t.Fatalf("EstimatedSize=%d want %d", got, want)
	}
}

func TestEstimatedSize_unknownBodyLengthAddsNothing(t *testing.T) {
	spy := &readSpy{}
	httpReq := originFormRequest()
	httpReq.Body = spy
	httpReq.ContentLength = -1
	got := New(httpReq, "192.0.2.1", nil).EstimatedSize()
	want := int64(len("/a") + len("h"))
	if got != want {
		t.Fatalf("EstimatedSize=%d want %d", got, want)
	}
	if spy.read {
		t.Fatal("EstimatedSize must not read Body")
	}
}

// originFormRequest is RequestURI /a and Host h with an empty Header map (Traefik origin-form).
func originFormRequest() *http.Request {
	httpReq := httptest.NewRequest(http.MethodGet, "/a", nil)
	httpReq.Host = "h"
	httpReq.Header = make(http.Header)
	return httpReq
}

func TestEstimatedSize_nilEmbed(t *testing.T) {
	got := Request{}.EstimatedSize()
	if got != 0 {
		t.Fatalf("EstimatedSize=%d want 0", got)
	}
}

// readSpy records whether Read was called. EstimatedSize must not touch Body.
type readSpy struct {
	read bool
}

func (s *readSpy) Read([]byte) (int, error) {
	s.read = true
	return 0, io.EOF
}

func (s *readSpy) Close() error { return nil }

// optionalProto is a set X-Forwarded-Proto value; nil on the case means the header is absent.
func optionalProto(value string) *string {
	return &value
}

// TestNew_hostnameIsLowerCaseWithoutPortOrTrailingDot proves New reads Host once in lower case,
// without its port and without one trailing dot, and that a later Host edit does not change it.
func TestNew_hostnameIsLowerCaseWithoutPortOrTrailingDot(t *testing.T) {
	for host, want := range map[string]string{
		"example.com:443":   "example.com",
		"[::1]:443":         "::1",
		"example.com":       "example.com",
		"EXAMPLE.com":       "example.com",
		"Example.Com:8080":  "example.com",
		"example.com.":      "example.com",
		"EXAMPLE.COM.:443":  "example.com",
		"[2001:DB8::1]:443": "2001:db8::1",
		"":                  "",
	} {
		httpReq := httptest.NewRequest(http.MethodGet, "/", nil)
		httpReq.Host = host
		req := New(httpReq, "", nil)
		httpReq.Host = "changed.example"
		if got := req.Hostname(); got != want {
			t.Errorf("Hostname for Host %q = %q want %q", host, got, want)
		}
	}
}
