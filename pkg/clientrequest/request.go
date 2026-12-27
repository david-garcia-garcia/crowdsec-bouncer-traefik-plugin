// Package clientrequest holds one inbound HTTP request together with the
// client address GetRemoteIP already chose, the constructor-owned scheme token, the host name,
// and the origin-form request URI.
package clientrequest

import (
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/ip"
)

const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
	// maxContentLengthContribution caps the ContentLength part of EstimatedSize at 50 MiB.
	maxContentLengthContribution = 50 * 1024 * 1024
)

// Request is one inbound request plus the GetRemoteIP address, the scheme token, and the host name.
// Callers keep the name req. Scopes, remediation origin, and captcha state stay off this type.
// Address, scheme, origin-form URI, and host name are fixed by New.
type Request struct {
	*http.Request
	ipAddr       net.IP // copy of the parsed address; nil when unparseable
	ipType       string // ip.FamilyOfIP(ipAddr): ipv4, ipv6, or empty
	ipAddrString string // ipAddr.String() when parsed; otherwise the raw extract for fail logs
	scheme       string // constructor token: http or https
	originForm   string // constructor snapshot of the origin-form request URI: escaped path plus query
	hostname     string // hostnameOf(Host): lower case, no port, no trailing dot
}

// New builds Request from the live request and the address GetRemoteIP already chose.
// When ipAddr is non-nil, IPAddrString is stored as ipAddr.String(). The family is ip.FamilyOfIP(ipAddr).
// Scheme, OriginFormURI, and Hostname are fixed here. Later edits to Host, URL, or the passed net.IP do not change them.
// New does not write onto the live *http.Request.
func New(httpReq *http.Request, remoteIP string, ipAddr net.IP) Request {
	if ipAddr != nil {
		ipAddr = append(net.IP(nil), ipAddr...)
		remoteIP = ipAddr.String()
	}
	return Request{
		Request:      httpReq,
		ipAddr:       ipAddr,
		ipType:       ip.FamilyOfIP(ipAddr),
		ipAddrString: remoteIP,
		scheme:       schemeOf(httpReq),
		originForm:   originFormURIOf(httpReq.URL),
		hostname:     hostnameOf(httpReq.Host),
	}
}

// IPAddr is the parsed client address captured by New. Nil when that address was unparseable.
// The returned slice is a copy.
func (r Request) IPAddr() net.IP {
	if r.ipAddr == nil {
		return nil
	}
	return append(net.IP(nil), r.ipAddr...)
}

// IPType is the address family captured by New: ip.FamilyOfIP of the parsed address (ipv4, ipv6, or empty).
func (r Request) IPType() string {
	return r.ipType
}

// IPAddrString is the client address string captured by New, the same address as IPAddr.
// A parsed address is ipAddr.String(); an unparsed extract stays as GetRemoteIP returned it.
func (r Request) IPAddrString() string {
	return r.ipAddrString
}

// Scheme is the constructor-owned client-facing scheme token (http or https).
func (r Request) Scheme() string {
	return r.scheme
}

// Hostname is the host name captured by New: Host in lower case, without the port and without one trailing dot.
// Host names are case-insensitive (RFC 4343) and Traefik routes Host() the same way, so
// "EXAMPLE.com." and "example.com:443" both read "example.com". Rule and bucket host conditions,
// the rate-limit host key, and the domain on the captcha and ban pages read it.
func (r Request) Hostname() string {
	return r.hostname
}

// HasOpaqueTarget reports a request target of the form "scheme:rest" with no slash after the colon, which Go
// keeps in URL.Opaque instead of URL.Path. It is none of the four forms of RFC 9112 section 3.2: "/path",
// "http://host/path", "host:port" (CONNECT), and "*" (OPTIONS). Go leaves Opaque empty for those four, also
// when the path is empty, as in "GET http://host".
func (r Request) HasOpaqueTarget() bool {
	return r.URL != nil && r.URL.Opaque != ""
}

// OriginFormURI is the origin-form request URI captured by New: the escaped path (a valid encoded
// spelling is kept), "/" when the path is empty, plus "?" and the raw query when there is one.
// It never carries a scheme or a host, whatever form the request target had (origin-form,
// absolute-form, or HTTP/2 :path), and it always starts with a slash.
func (r Request) OriginFormURI() string {
	return r.originForm
}

// EstimatedSize is the inbound request size for dropped / byte usage-metrics.
// It sums RequestURI, Host, each Header map key once plus each header value, and capped ContentLength.
// It does not read Body and does not reconstruct a wire image.
func (r Request) EstimatedSize() int64 {
	if r.Request == nil {
		return 0
	}
	// Sum the live request-target and the server-lifted Host field.
	n := int64(len(r.RequestURI) + len(r.Host))
	// Add each Header map key once and each header value. Host is not reconstructed from Header.
	for name, values := range r.Header {
		n += int64(len(name))
		for _, value := range values {
			n += int64(len(value))
		}
	}
	// Count declared ContentLength when known; cap that part at 50 MiB. Do not read Body.
	if r.ContentLength >= 0 {
		contentLength := r.ContentLength
		if contentLength > maxContentLengthContribution {
			contentLength = maxContentLengthContribution
		}
		n += contentLength
	}
	return n
}

// originFormURIOf builds the origin-form URI from the path, encoded path, and query of requestURL.
// A fresh url.URL without scheme, host, or opaque part keeps "//x/y" a path. Nil gives "/".
func originFormURIOf(requestURL *url.URL) string {
	if requestURL == nil {
		return "/"
	}
	originForm := url.URL{
		Path:     requestURL.Path,
		RawPath:  requestURL.RawPath,
		RawQuery: requestURL.RawQuery,
	}
	uri := originForm.RequestURI()
	if !strings.HasPrefix(uri, "/") {
		return "/" + uri
	}
	return uri
}

// hostnameOf drops the port when SplitHostPort succeeds, then one trailing dot, then lowers the case.
func hostnameOf(host string) string {
	if withoutPort, _, err := net.SplitHostPort(host); err == nil {
		host = withoutPort
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// schemeOf derives the scheme token from proto-then-TLS. It does not re-check hop trust.
func schemeOf(httpReq *http.Request) string {
	proto := strings.TrimSpace(httpReq.Header.Get("X-Forwarded-Proto"))
	if strings.EqualFold(proto, schemeHTTPS) {
		return schemeHTTPS
	}
	if strings.EqualFold(proto, schemeHTTP) {
		return schemeHTTP
	}
	if httpReq.TLS != nil {
		return schemeHTTPS
	}
	return schemeHTTP
}
