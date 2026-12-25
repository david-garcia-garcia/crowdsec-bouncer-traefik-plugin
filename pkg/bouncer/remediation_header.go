package bouncer

import (
	"net/http"
	"strings"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/answerwriter"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
)

// Closed header kind and reason tokens for bouncerRemediationHeadersCustomName.
const (
	headerKindBan     = "ban"
	headerKindCaptcha = "captcha"
	headerKindError   = "error"

	headerReasonLAPI                 = "lapi"
	headerReasonRules                = "rules"
	headerReasonLAPIFailure          = "lapi-failure"
	headerReasonLAPIBackoff          = "lapi-backoff"
	headerReasonStreamUnhealthy      = "stream-unhealthy"
	headerReasonCacheFail            = "cache-fail"
	headerReasonAppsec               = "appsec"
	headerReasonAppsecChallengeEmpty = "appsec-challenge-empty"
	headerReasonAppsecActionEmpty    = "appsec-action-empty"
	headerReasonAppsecFailure        = "appsec-failure"
	headerReasonAppsecBackoff        = "appsec-backoff"
	headerReasonRateLimit            = "ratelimit"
	headerReasonRateLimitFailure     = "ratelimit-failure"
	headerReasonRateLimitBackoff     = "ratelimit-backoff"
	headerReasonModsec               = "modsec"
	headerReasonModsecFailure        = "modsec-failure"
	headerReasonModsecBackoff        = "modsec-backoff"
	headerReasonCaptchaDowngrade     = "captcha-downgrade"
	headerReasonChallenge            = "challenge"
	headerReasonClientDisconnected   = "client-disconnected"
	headerReasonClientBodyRead       = "client-body-read"
	headerReasonBodyReadTimeout      = "body-read-timeout"

	headerKeyAction = "a"
	headerKeyReason = "r"
	headerKeyOrigin = "o"
	headerKeyBucket = "b"
	headerKeyWrite  = "w"
)

// formatRemediationHeader builds the value as a Structured Fields Dictionary (RFC 9651) with short keys
// and no spaces: a=kind,r=reason, then o=<origin> for lapi or b=<bucket> for ratelimit when that field is
// non-empty (headerThirdField). Empty kind or reason returns empty; it does not invent allow: pass.
func formatRemediationHeader(kind, reason, origin string) string {
	kindItem, reasonItem := sfBareItem(kind), sfBareItem(reason)
	if kindItem == "" || reasonItem == "" {
		return ""
	}
	value := headerKeyAction + "=" + kindItem + "," + headerKeyReason + "=" + reasonItem
	if key, third := headerThirdField(reason, origin); third != "" {
		value += "," + key + "=" + third
	}
	return value
}

// headerThirdField is the key and encoded value of the extra member a reason carries: o=<metrics origin>
// for lapi, b=<bucket name> (the origin after plugin:ratelimit:) for ratelimit, and none for the ratelimit
// origin without a bucket (plugin:ratelimit). Every other reason has none.
func headerThirdField(reason, origin string) (key, value string) {
	switch reason {
	case headerReasonLAPI:
		return headerKeyOrigin, sfBareItem(origin)
	case headerReasonRateLimit:
		if !strings.HasPrefix(origin, lapi.OriginPluginRateLimitPrefix) {
			return "", ""
		}
		return headerKeyBucket, sfBareItem(origin[len(lapi.OriginPluginRateLimitPrefix):])
	default:
		return "", ""
	}
}

// setRemediationHeader sets bouncerRemediationHeadersCustomName to the formatted value for this response.
// It does nothing when the operator did not name the header or the value is empty.
func (b *Bouncer) setRemediationHeader(rw http.ResponseWriter, kind, reason, origin string) {
	if b.remediationCustomHeader == "" {
		return
	}
	if value := formatRemediationHeader(kind, reason, origin); value != "" {
		rw.Header().Set(b.remediationCustomHeader, value)
	}
}

// finishOwnAnswer ends a response the bouncer wrote itself. When it did not reach the client whole, the
// verdict header gets w=timeout or w=closed. The client's headers are already sent: only the access log,
// which Traefik writes after the plugin returns, shows it.
func (b *Bouncer) finishOwnAnswer(answer *answerwriter.Writer) {
	cut := answer.Finish()
	if cut == "" || b.remediationCustomHeader == "" {
		return
	}
	if verdict := answer.Header().Get(b.remediationCustomHeader); verdict != "" {
		answer.Header().Set(b.remediationCustomHeader, verdict+","+headerKeyWrite+"="+cut)
	}
}

// sfBareItem serializes value as a Structured Fields bare item: a token when it is one (letter or *
// first, then tchar, ":" or "/"), otherwise a quoted string. Surrounding spaces are trimmed, and bytes a
// string cannot hold (controls, DEL, non-ASCII) are dropped, so the value cannot split a log line.
// Empty in, or nothing left, returns empty.
func sfBareItem(value string) string {
	var b strings.Builder
	for _, c := range []byte(value) {
		if c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	value = strings.TrimSpace(b.String())
	if value == "" || isSFToken(value) {
		return value
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
}

// isSFToken reports whether value is a Structured Fields token (RFC 9651 section 3.3.4).
func isSFToken(value string) bool {
	for i, c := range []byte(value) {
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if i == 0 {
			if !isAlpha && c != '*' {
				return false
			}
			continue
		}
		if !isAlpha && !(c >= '0' && c <= '9') && !strings.ContainsRune("!#$%&'*+-.^_`|~:/", rune(c)) {
			return false
		}
	}
	return value != ""
}

// headerReasonFromOrigin maps a metrics origin to a closed header reason.
// Plugin origins stay a reason token. Every other origin is lapi (o= carries that origin).
// A *-backoff reason is never derived here: a backoff answer shares its leg's failure origin, and
// the leg that answered the gate skip passes that reason to the writer.
func headerReasonFromOrigin(origin string) string {
	if strings.HasPrefix(origin, lapi.OriginPluginRulesPrefix) {
		return headerReasonRules
	}
	if strings.HasPrefix(origin, lapi.OriginPluginRateLimitPrefix) {
		return headerReasonRateLimit
	}
	switch origin {
	case lapi.OriginPluginLapiFailure:
		return headerReasonLAPIFailure
	case lapi.OriginPluginTechStreamFail:
		return headerReasonStreamUnhealthy
	case lapi.OriginPluginTechCacheFail:
		return headerReasonCacheFail
	case lapi.OriginPluginAppsecFailure:
		return headerReasonAppsecFailure
	case lapi.OriginPluginRateLimitChallengeForm:
		return headerReasonRateLimit
	case lapi.OriginPluginRateLimitFailure:
		return headerReasonRateLimitFailure
	case lapi.OriginPluginModsecFailure:
		return headerReasonModsecFailure
	default:
		return headerReasonLAPI
	}
}

// formatAppsecRelayHeader is the structured header for a relayed AppSec envelope (challenge, or an unknown action with a body).
// An unknown action is kept as the a= member, serialized like any other bare item.
func formatAppsecRelayHeader(action string) string {
	switch action {
	case appsec.ActionChallenge:
		return formatRemediationHeader(headerKindCaptcha, headerReasonChallenge, "")
	default:
		return formatRemediationHeader(action, headerReasonAppsec, "")
	}
}
