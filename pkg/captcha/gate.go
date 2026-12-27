package captcha

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/clientrequest"
)

const (
	gateCookieName     = "crowdsec_captcha_gate"
	clockSkewSeconds   = 30
	gatePayloadVersion = "v1"
	// maxCheckedGateCookies bounds the HMAC work of one Check. A browser holds one host-only gate cookie plus
	// at most one per parent domain, so 10 is above what the plugin can produce.
	maxCheckedGateCookies = 10
)

func mintGateValue(secret []byte, bindIP bool, remoteIP string, issued time.Time) string {
	bindFlag := "0"
	ip := ""
	if bindIP {
		bindFlag = "1"
		ip = remoteIP
	}
	prefix := fmt.Sprintf("%s.%d.%s.%s", gatePayloadVersion, issued.Unix(), bindFlag, ip)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(prefix))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return prefix + "." + sig
}

func validateGateValue(secret []byte, bindIPConfig bool, remoteIP, value string, now time.Time, gracePeriodSeconds int64) bool {
	if value == "" {
		return false
	}
	lastDot := strings.LastIndex(value, ".")
	if lastDot <= 0 || lastDot >= len(value)-1 {
		return false
	}
	prefix := value[:lastDot]
	sig := value[lastDot+1:]
	expectedMac := hmac.New(sha256.New, secret)
	_, _ = expectedMac.Write([]byte(prefix))
	expectedSig := base64.RawURLEncoding.EncodeToString(expectedMac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(expectedSig)) {
		return false
	}
	parts := strings.SplitN(prefix, ".", 4)
	if len(parts) != 4 || parts[0] != gatePayloadVersion {
		return false
	}
	issuedUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return false
	}
	issued := time.Unix(issuedUnix, 0)
	expires := issued.Add(time.Duration(gracePeriodSeconds) * time.Second)
	if now.Before(issued.Add(-clockSkewSeconds * time.Second)) {
		return false
	}
	if now.After(expires) {
		return false
	}
	if bindIPConfig {
		if parts[2] != "1" || parts[3] != remoteIP {
			return false
		}
	}
	return true
}

// setGateCookie writes crowdsec_captcha_gate onto rw. An empty domain makes it a host-only cookie.
func setGateCookie(rw http.ResponseWriter, req clientrequest.Request, value string, maxAge int64, domain string) {
	cookie := &http.Cookie{
		Name:     gateCookieName,
		Value:    value,
		Path:     "/",
		Domain:   domain,
		MaxAge:   int(maxAge),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	// Secure iff the inbound-request scheme is https. Captcha does not read proto or TLS.
	if req.Scheme() == "https" {
		cookie.Secure = true
	}
	http.SetCookie(rw, cookie)
}

// gateCookieDomainFor is the shortest of domains that equals the request host or is a suffix of it after a dot.
// It is empty when none covers the host. domains is the normalized bouncerCaptchaGateCookieDomains list.
func gateCookieDomainFor(domains []string, req clientrequest.Request) string {
	hostname := req.Hostname()
	// Hostname drops a trailing dot, but a browser on "app.example.com." drops a Domain=example.com cookie.
	if strings.HasPrefix(strings.ToLower(req.Host), hostname+".") {
		return ""
	}
	shortest := ""
	for _, domain := range domains {
		if hostname != domain && !strings.HasSuffix(hostname, "."+domain) {
			continue
		}
		if shortest == "" || len(domain) < len(shortest) {
			shortest = domain
		}
	}
	return shortest
}

// hasValidGateCookie validates the gate cookies of req in request order and stops at the first valid one,
// or after maxCheckedGateCookies. Cookies with another name do not count.
func (c *Client) hasValidGateCookie(req clientrequest.Request) bool {
	now := time.Now()
	checked := 0
	for _, cookie := range req.Cookies() {
		if cookie.Name != gateCookieName {
			continue
		}
		if validateGateValue(c.gateSecret, c.gateBindIP, req.IPAddrString(), cookie.Value, now, c.gracePeriodSeconds) {
			return true
		}
		checked++
		if checked == maxCheckedGateCookies {
			return false
		}
	}
	return false
}
