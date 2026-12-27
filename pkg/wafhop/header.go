package wafhop

import (
	"net/http"
	"strings"
)

// IsHopByHopHeader reports a header that describes one connection, not the request (RFC 9110 section 7.6.1).
// The plugin opens its own connection to the WAF, so no WAF hop forwards or relays these:
//
//   - Connection: options for this connection (RFC 9110 section 7.6.1).
//   - Keep-Alive: parameters of a persistent connection (RFC 2068 section 19.7.1).
//   - Proxy-Authenticate: a proxy asks its client for credentials (RFC 9110 section 11.7.1).
//   - Proxy-Authorization: the client's credentials for that proxy (RFC 9110 section 11.7.2).
//   - Proxy-Connection: non-standard form of Connection for proxies (RFC 9112 appendix C.2.2).
//   - TE: transfer codings the client accepts, and whether it accepts trailers (RFC 9110 section 10.1.4).
//   - Trailer: names of the fields sent after the body (RFC 9110 section 6.6.2).
//   - Transfer-Encoding: how the body is framed, such as chunked (RFC 9112 section 6.1).
//   - Upgrade: protocols to switch this connection to, such as websocket (RFC 9110 section 7.8).
//
// "Trailers" is not one of them. RFC 2616 section 13.5.1 listed it by mistake for Trailer, and it is an
// ordinary header. Traefik forwards it, and Expect, to the application, so the WAF must see both.
//
// The list is static on purpose: a pattern such as every Proxy-* name would let a client hide a header of
// its own choosing from the WAF.
func IsHopByHopHeader(name string) bool {
	switch http.CanonicalHeaderKey(name) {
	case "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection",
		"Te", "Trailer", "Transfer-Encoding", "Upgrade":
		return true
	default:
		return false
	}
}

// CopyEndToEndHeaders appends the headers of src onto dst, except hop-by-hop names and omit (case-insensitive).
// Values are copied, so dst never aliases src's slices.
//
// Names the client lists in its own Connection header are copied on purpose. RFC 9110 tells a proxy to
// drop them, but a WAF copy is an inspection copy: honoring that rule would let a client hide Cookie
// (or any other header) from the WAF with "Connection: Cookie". The static hop-by-hop list is the whole filter.
func CopyEndToEndHeaders(dst, src http.Header, omit ...string) {
	for name, values := range src {
		if IsHopByHopHeader(name) || matchesAny(name, omit) {
			continue
		}
		for _, value := range values {
			dst.Add(name, value)
		}
	}
}

func matchesAny(name string, names []string) bool {
	for _, candidate := range names {
		if strings.EqualFold(name, candidate) {
			return true
		}
	}
	return false
}
