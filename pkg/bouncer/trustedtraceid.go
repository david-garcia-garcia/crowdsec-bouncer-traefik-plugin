package bouncer

import (
	"regexp"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
)

// trustedTraceIDToken is A-Z a-z 0-9 _ . : - with length 1–200.
var trustedTraceIDToken = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,200}$`)

// trustedTraceID drops client-controlled header bytes that are not a conservative token so text/template cannot emit them into the ban body.
func trustedTraceID(headerValue string) string {
	if trustedTraceIDToken.MatchString(headerValue) {
		return headerValue
	}
	return ""
}

// traceID is this request's trace id: the first value of bouncerTraceHeadersCustomName when it passes
// trustedTraceID, else empty (also when the setting is empty). The ban page {{ .TraceID }} and the AppSec
// transaction id both use it, so they always match.
func (b *Bouncer) traceID(req clientrequest.Request) string {
	if b.traceCustomHeader == "" {
		return ""
	}
	return trustedTraceID(req.Header.Get(b.traceCustomHeader))
}
