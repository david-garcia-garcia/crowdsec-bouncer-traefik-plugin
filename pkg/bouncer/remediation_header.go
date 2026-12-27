package bouncer

import (
	"net/http"
	"strings"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/appsec"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
)

// Closed header kind, reason, and leg-state tokens for bouncerRemediationHeadersCustomName.
const (
	headerKindBan     = "ban"
	headerKindCaptcha = "captcha"
	headerKindError   = "error"
	// headerKindPass is the action of a request no check answered. It has no reason. Leg states only.
	headerKindPass = "pass"
	// headerKindUnknown replaces an AppSec action with no character the header can hold. Leg states only.
	headerKindUnknown = "unknown"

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
	headerReasonServerReadTimeout    = "server-read-timeout"
	headerReasonCaptchaSolved        = "solved"
	// Reasons of the plugin's own answers that carry the header only with leg states on.
	headerReasonBodyTooLarge        = "body-too-large"
	headerReasonChallengeUnanswered = "challenge-unanswered"
	headerReasonClientAddress       = "client-address"

	headerKeyAction = "a"
	headerKeyReason = "r"
	headerKeyOrigin = "o"
	headerKeyBucket = "b"

	// State of one leg for a request (bouncerRemediationHeadersLegStates). The member key is legBinding.leg.
	legStateOK      = "ok"      // gave a verdict: allow
	legStateBlocked = "blocked" // gave a verdict: block or challenge, whatever the router then did
	legStateFailure = "failure" // was needed and gave no verdict, whatever the failure action
	legStateBackoff = "backoff" // skipped by its backoff gate
	legStateBypass  = "bypass"  // skipped on purpose: action rule, trusted client, or the captcha page's own request
)

// headerValueCaptchaSolved is the formatted value of the redirect after a solve. A constant, so the captcha
// gate does not build it on every challenge page.
const headerValueCaptchaSolved = headerKeyAction + "=" + headerKindCaptcha + "," + headerKeyReason + "=" + headerReasonCaptchaSolved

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
		rw.Header().Set(b.remediationCustomHeader, b.withLegStates(rw, value))
	}
}

// noteLegState appends the state of one leg to the verdict header of this response. The header holds
// ",<leg>=<state>" members until the writer of the response puts its a= value in front (withLegStates).
// It does nothing with leg states off or on a leg this router does not use. A leg notes its state once
// per request, before it applies any action.
func (b *Bouncer) noteLegState(rw http.ResponseWriter, leg *legBinding, state string) {
	if !b.legStatesInHeader || !leg.subscribed {
		return
	}
	header := rw.Header()
	header.Set(b.remediationCustomHeader, header.Get(b.remediationCustomHeader)+","+leg.leg+"="+state)
}

// withLegStates returns the formatted value followed by the leg states noted so far, or value unchanged
// with leg states off. The caller sets the result on the header, once per response.
func (b *Bouncer) withLegStates(rw http.ResponseWriter, value string) string {
	if !b.legStatesInHeader {
		return value
	}
	return value + rw.Header().Get(b.remediationCustomHeader)
}

// setLegStatesPassHeader completes the verdict header of a request that goes on to next: a=pass, no reason, and the
// noted leg states. It does nothing with leg states off.
func (b *Bouncer) setLegStatesPassHeader(rw http.ResponseWriter) {
	if !b.legStatesInHeader {
		return
	}
	rw.Header().Set(b.remediationCustomHeader, b.withLegStates(rw, headerKeyAction+"="+headerKindPass))
}

// setLegStatesErrorHeader completes the verdict header of an answer of the plugin itself that carries no
// header with leg states off: a=error, reason, and the noted leg states.
func (b *Bouncer) setLegStatesErrorHeader(rw http.ResponseWriter, reason string) {
	if !b.legStatesInHeader {
		return
	}
	b.setRemediationHeader(rw, headerKindError, reason, "")
}

// appsecRelayHeaderValue is the verdict header value of a relayed AppSec answer, with the noted leg states.
// An action with no character the header can hold gives an empty value, or a=unknown with leg states on.
func (b *Bouncer) appsecRelayHeaderValue(rw http.ResponseWriter, action string) string {
	value := formatAppsecRelayHeader(action)
	if value == "" && b.legStatesInHeader {
		value = formatRemediationHeader(headerKindUnknown, headerReasonAppsec, "")
	}
	return b.withLegStates(rw, value)
}

// captchaSolvedHeaderValue is the verdict header value of the redirect after a solve, with the noted leg states.
func (b *Bouncer) captchaSolvedHeaderValue(rw http.ResponseWriter) string {
	return b.withLegStates(rw, headerValueCaptchaSolved)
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
