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
	// headerKindPass is the action of a request no check answered. Its only reason is headerReasonTrusted.
	headerKindPass = "pass"
	// headerKindUnknown replaces an AppSec action, or rule names, with no character the header can hold.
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
	headerReasonCaptchaFailure       = "captcha-failure"
	headerReasonCaptchaBackoff       = "captcha-backoff"
	headerReasonChallenge            = "challenge"
	headerReasonClientDisconnected   = "client-disconnected"
	headerReasonClientBodyRead       = "client-body-read"
	headerReasonBodyReadTimeout      = "body-read-timeout"
	headerReasonServerReadTimeout    = "server-read-timeout"
	headerReasonCaptchaSolved        = "solved"
	// headerReasonCaptchaUnchecked is the reason of the redirect of a captcha form that nothing validated.
	headerReasonCaptchaUnchecked    = "unchecked"
	headerReasonBodyTooLarge        = "body-too-large"
	headerReasonChallengeUnanswered = "challenge-unanswered"
	headerReasonClientAddress       = "client-address"
	// headerReasonTrusted is the reason of a=pass for a client in bouncerClientTrustedIps.
	headerReasonTrusted = "trusted"
	// headerReasonUnfinished stays only when no exit of ServeHTTP set the verdict.
	headerReasonUnfinished = "unfinished"

	headerKeyAction = "a"
	headerKeyReason = "r"
	headerKeyOrigin = "o"
	headerKeyBucket = "b"
	headerKeyRules  = "rules" // names of the action rules that matched

	// Keys of the legs (legBinding.headerKey).
	headerKeyLAPI      = "l"
	headerKeyRateLimit = "rl"
	headerKeyAppSec    = "as"
	headerKeyModSec    = "ms"
	// headerKeyCauseSuffix after the key of a leg is the key of its failure cause: l-r.
	headerKeyCauseSuffix = "-r"

	// State of one leg for a request. The member key is legBinding.headerKey.
	legStateOK      = "ok"      // gave a verdict: allow
	legStateBlock   = "block"   // gave a verdict: block or challenge, whatever the router then did
	legStateFail    = "fail"    // was needed and gave no verdict, whatever the failure action
	legStateBackoff = "backoff" // skipped by its backoff gate
	legStateBypass  = "bypass"  // skipped on purpose: action rule, or the captcha page's own request
	legStateOff     = "off"     // this router does not use the leg
)

// headerValueCaptchaSolved is the formatted value of the redirect after a solve. A constant, so the captcha
// gate does not build it on every challenge page.
const headerValueCaptchaSolved = headerKeyAction + "=" + headerKindCaptcha + "," + headerKeyReason + "=" + headerReasonCaptchaSolved

// headerValueUnfinished is the verdict header of a request until its answer is known.
const headerValueUnfinished = headerKeyAction + "=" + headerKindError + "," + headerKeyReason + "=" + headerReasonUnfinished

// headerValueCaptchaUnchecked is the formatted value of the redirect of a captcha form that nothing validated.
const headerValueCaptchaUnchecked = headerKeyAction + "=" + headerKindCaptcha + "," + headerKeyReason + "=" + headerReasonCaptchaUnchecked

// headerValuePass is the formatted value of a request that no check answered.
const headerValuePass = headerKeyAction + "=" + headerKindPass

// headerMemberObserved ends the value of a verdict that was not applied.
const headerMemberObserved = ",m=observe"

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

// legStates is the record of one request: the action rules that matched, the state of each leg, whether the
// running step observes, and the first verdict that was observed instead of applied.
// It is nil on a router with no header name that observes nothing; every method accepts nil.
type legStates struct {
	// inHeader reports that the router has a header name. Without one the record holds observing only.
	inHeader bool
	// parts are the pieces of the ",rules=<names>", ",<key>=<state>", and ",<key>-r=<cause>" members, joined once: under Yaegi each + costs an allocation.
	parts []string
	// observing reports that the running step evaluates and does not answer.
	observing bool
	// observedValue is the formatted value of the first observed verdict, without the leg states. Empty without one.
	observedValue string
}

// legStatesParts is the room for the rules (two pieces), four legs of four pieces each, and one failure cause (five pieces).
const legStatesParts = 23

// newLegStates starts the record of one request, or returns nil when the router has no header name and
// observes nothing. The header says a=error,r=unfinished until the writer of the response replaces it, so a
// panic or an exit that sets no verdict stays visible. That also replaces the value of an earlier middleware.
func (b *Bouncer) newLegStates(rw http.ResponseWriter) *legStates {
	if b.remediationCustomHeader != "" {
		rw.Header().Set(b.remediationCustomHeader, headerValueUnfinished)
		return &legStates{inHeader: true, parts: make([]string, 0, legStatesParts)}
	}
	if b.observed.any() {
		return &legStates{}
	}
	return nil
}

// reported reports whether the states end up in a header. Callers skip work that only the header needs.
func (s *legStates) reported() bool {
	return s != nil && s.inHeader
}

// startStep sets whether the step that runs next observes.
func (s *legStates) startStep(observes bool) {
	if s == nil {
		return
	}
	s.observing = observes
}

// observes reports whether the running step evaluates and does not answer.
func (s *legStates) observes() bool {
	return s != nil && s.observing
}

// observe reports whether the running step observes, and then keeps the verdict its caller was about to
// write, unless an earlier one is kept. Every writer of a verdict asks it before any side effect, and
// writes nothing when it is true.
func (s *legStates) observe(kind, reason, origin string) bool {
	if !s.observes() {
		return false
	}
	if s.inHeader && s.observedValue == "" {
		s.observedValue = formatRemediationHeader(kind, reason, origin)
	}
	return true
}

// setRules records the action rules that matched (httprule.ActionMatch.RuleNames), before any leg sets its
// state. Names with no character the header can hold give rules=unknown, so a match always leaves a trace.
func (s *legStates) setRules(names string) {
	if !s.reported() || names == "" {
		return
	}
	item := sfBareItem(names)
	if item == "" {
		item = headerKindUnknown
	}
	s.parts = append(s.parts, ","+headerKeyRules+"=", item)
}

// set records the state of one leg. A leg sets its state once per request, before it applies any action.
func (s *legStates) set(leg *legBinding, state string) {
	if !s.reported() {
		return
	}
	s.parts = append(s.parts, ",", leg.headerKey, "=", state)
}

// setFailure records legStateFail for one leg and its cause, a failurecause name: <key>=fail,<key>-r=<cause>.
func (s *legStates) setFailure(leg *legBinding, cause string) {
	if !s.reported() {
		return
	}
	s.set(leg, legStateFail)
	s.parts = append(s.parts, ",", leg.headerKey, headerKeyCauseSuffix, "=", cause)
}

// appendTo returns value followed by the states recorded so far.
func (s *legStates) appendTo(value string) string {
	if !s.reported() {
		return value
	}
	return value + strings.Join(s.parts, "")
}

// setRemediationHeader sets bouncerRemediationHeadersCustomName to the formatted value and the leg states for
// this response. It does nothing when the operator did not name the header or the value is empty.
func (b *Bouncer) setRemediationHeader(rw http.ResponseWriter, states *legStates, kind, reason, origin string) {
	if b.remediationCustomHeader == "" {
		return
	}
	if value := formatRemediationHeader(kind, reason, origin); value != "" {
		rw.Header().Set(b.remediationCustomHeader, states.appendTo(value))
	}
}

// setHeaderBeforeNext sets the verdict header of a request that goes on to next: the first observed verdict
// with m=observe last, or a=pass with no reason. Both carry the leg states.
func (b *Bouncer) setHeaderBeforeNext(rw http.ResponseWriter, states *legStates) {
	if !states.reported() {
		return
	}
	if states.observedValue != "" {
		rw.Header().Set(b.remediationCustomHeader, states.appendTo(states.observedValue)+headerMemberObserved)
		return
	}
	rw.Header().Set(b.remediationCustomHeader, states.appendTo(headerValuePass))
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

// appsecRelayVerdict is the header kind and reason of a relayed AppSec envelope (challenge, or an unknown
// action with a body). An unknown action is kept as the kind, and one with no character the header can hold
// is headerKindUnknown.
func appsecRelayVerdict(action string) (kind, reason string) {
	if action == appsec.ActionChallenge {
		return headerKindCaptcha, headerReasonChallenge
	}
	if sfBareItem(action) == "" {
		return headerKindUnknown, headerReasonAppsec
	}
	return action, headerReasonAppsec
}
